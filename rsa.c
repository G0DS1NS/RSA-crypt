#include "rsa_internal.h"

#include <string.h>

enum { HASH_BYTES = 32, DB_BYTES = RSA_BYTES - HASH_BYTES - 1 };

static void hash(const void *data, size_t size, uint8_t digest[HASH_BYTES])
{
    sha256_ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, size);
    sha256_final(&ctx, digest);
}

static void mgf1_xor(uint8_t *target, size_t size, const uint8_t *seed, size_t seed_size)
{
    uint8_t digest[HASH_BYTES];
    for (uint32_t counter = 0; size != 0; ++counter) {
        const uint8_t be[4] = {
            (uint8_t)(counter >> 24), (uint8_t)(counter >> 16),
            (uint8_t)(counter >> 8), (uint8_t)counter
        };
        sha256_ctx ctx;
        sha256_init(&ctx);
        sha256_update(&ctx, seed, seed_size);
        sha256_update(&ctx, be, sizeof be);
        sha256_final(&ctx, digest);
        size_t count = size < sizeof digest ? size : sizeof digest;
        for (size_t i = 0; i < count; ++i) target[i] ^= digest[i];
        target += count;
        size -= count;
    }
    crypt_wipe(digest, sizeof digest);
}

static uint32_t difference(const uint8_t *a, const uint8_t *b, size_t size)
{
    uint32_t bits = 0;
    for (size_t i = 0; i < size; ++i) bits |= (uint32_t)(a[i] ^ b[i]);
    return bits;
}

rsa_status rsa_encrypt(const rsa_key *key, const void *message, size_t message_size,
                       uint8_t ciphertext[RSA_BYTES])
{
    if (!rsa_key_allows(key, RSA_ENCRYPTION, 0) || !ciphertext ||
        (!message && message_size) || message_size > RSA_OAEP_MAX)
        return RSA_INVALID_ARGUMENT;

    uint8_t em[RSA_BYTES] = {0};
    uint8_t *seed = em + 1;
    uint8_t *db = seed + HASH_BYTES;
    rsa_status status = rsa_random(seed, HASH_BYTES);
    if (status == RSA_OK) {
        hash(NULL, 0, db);
        db[DB_BYTES - 1 - message_size] = 1;
        if (message_size) memcpy(db + DB_BYTES - message_size, message, message_size);
        mgf1_xor(db, DB_BYTES, seed, HASH_BYTES);
        mgf1_xor(seed, HASH_BYTES, db, DB_BYTES);
        status = rsa_public_operation(key, em, ciphertext);
    }
    crypt_wipe(em, sizeof em);
    return status;
}

rsa_status rsa_decrypt(const rsa_key *key, const uint8_t *ciphertext,
                       size_t ciphertext_size, uint8_t message[RSA_OAEP_MAX],
                       size_t *message_size)
{
    if (!message_size) return RSA_INVALID_ARGUMENT;
    *message_size = 0;
    if (!rsa_key_allows(key, RSA_ENCRYPTION, 1) || !message || !ciphertext)
        return RSA_INVALID_ARGUMENT;
    if (ciphertext_size != RSA_BYTES) return RSA_REJECTED;

    uint8_t em[RSA_BYTES] = {0}, label_hash[HASH_BYTES];
    rsa_status status = rsa_private_operation(key, ciphertext, em);
    if (status == RSA_OK || status == RSA_REJECTED) {
        uint8_t *seed = em + 1;
        uint8_t *db = seed + HASH_BYTES;
        mgf1_xor(seed, HASH_BYTES, db, DB_BYTES);
        mgf1_xor(db, DB_BYTES, seed, HASH_BYTES);
        hash(NULL, 0, label_hash);
        uint32_t bad = (uint32_t)(status != RSA_OK) | em[0] |
                       difference(db, label_hash, HASH_BYTES);

        uint32_t seeking = 1, offset = 0;
        for (uint32_t i = HASH_BYTES; i < DB_BYTES; ++i) {
            uint32_t byte = db[i];
            uint32_t is_one = rsa_nonzero(byte ^ 1u) ^ 1u;
            bad |= seeking & (is_one ^ 1u) & rsa_nonzero(byte);
            uint32_t mask = rsa_mask(seeking & is_one);
            offset ^= (offset ^ (i + 1)) & mask;
            seeking &= is_one ^ 1u;
        }
        bad |= seeking;
        status = RSA_REJECTED;
        if (bad == 0) {
            *message_size = DB_BYTES - offset;
            memcpy(message, db + offset, *message_size);
            status = RSA_OK;
        }
    }
    crypt_wipe(em, sizeof em);
    crypt_wipe(label_hash, sizeof label_hash);
    return status;
}

static void pss_hash(const void *message, size_t size,
                     const uint8_t salt[HASH_BYTES], uint8_t digest[HASH_BYTES])
{
    const uint8_t zeros[8] = {0};
    uint8_t message_digest[HASH_BYTES];
    hash(message, size, message_digest);
    sha256_ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, zeros, sizeof zeros);
    sha256_update(&ctx, message_digest, sizeof message_digest);
    sha256_update(&ctx, salt, HASH_BYTES);
    sha256_final(&ctx, digest);
    crypt_wipe(message_digest, sizeof message_digest);
}

rsa_status rsa_sign(const rsa_key *key, const void *message, size_t message_size,
                    uint8_t signature[RSA_BYTES])
{
    if (!rsa_key_allows(key, RSA_SIGNATURE, 1) || !signature ||
        (!message && message_size) || message_size > UINT64_MAX / 8)
        return RSA_INVALID_ARGUMENT;

    uint8_t em[RSA_BYTES] = {0}, result[RSA_BYTES];
    uint8_t *salt = em + DB_BYTES - HASH_BYTES;
    rsa_status status = rsa_random(salt, HASH_BYTES);
    if (status == RSA_OK) {
        salt[-1] = 1;
        pss_hash(message, message_size, salt, em + DB_BYTES);
        mgf1_xor(em, DB_BYTES, em + DB_BYTES, HASH_BYTES);
        em[0] &= 0x7fu;
        em[RSA_BYTES - 1] = 0xbcu;
        status = rsa_private_operation(key, em, result);
        if (status == RSA_OK) memcpy(signature, result, sizeof result);
    }
    crypt_wipe(result, sizeof result);
    crypt_wipe(em, sizeof em);
    return status;
}

rsa_status rsa_verify(const rsa_key *key, const void *message, size_t message_size,
                      const uint8_t *signature, size_t signature_size)
{
    if (!rsa_key_allows(key, RSA_SIGNATURE, 0) || !signature ||
        (!message && message_size) || message_size > UINT64_MAX / 8)
        return RSA_INVALID_ARGUMENT;
    if (signature_size != RSA_BYTES) return RSA_REJECTED;

    uint8_t em[RSA_BYTES] = {0}, digest[HASH_BYTES];
    if (rsa_public_operation(key, signature, em) != RSA_OK) return RSA_REJECTED;
    uint32_t bad = (em[RSA_BYTES - 1] ^ 0xbcu) | (em[0] & 0x80u);
    mgf1_xor(em, DB_BYTES, em + DB_BYTES, HASH_BYTES);
    em[0] &= 0x7fu;
    for (size_t i = 0; i < DB_BYTES - HASH_BYTES - 1; ++i) bad |= em[i];
    bad |= em[DB_BYTES - HASH_BYTES - 1] ^ 1u;
    pss_hash(message, message_size, em + DB_BYTES - HASH_BYTES, digest);
    bad |= difference(digest, em + DB_BYTES, HASH_BYTES);
    crypt_wipe(em, sizeof em);
    crypt_wipe(digest, sizeof digest);
    return bad ? RSA_REJECTED : RSA_OK;
}
