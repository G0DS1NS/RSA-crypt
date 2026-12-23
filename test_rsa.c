#include "rsa.h"
#include "sha256.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do { \
    if (!(expr)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); exit(1); } \
} while (0)

static void test_sha256(void)
{
    const uint8_t abc[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    const uint8_t multiblock[32] = {
        0x24,0x8d,0x6a,0x61,0xd2,0x06,0x38,0xb8,0xe5,0xc0,0x26,0x93,0x0c,0x3e,0x60,0x39,
        0xa3,0x3c,0xe4,0x59,0x64,0xff,0x21,0x67,0xf6,0xec,0xed,0xd4,0x19,0xdb,0x06,0xc1
    };
    uint8_t digest[32];
    sha256_ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, "a", 1);
    sha256_update(&ctx, "bc", 2);
    sha256_final(&ctx, digest);
    CHECK(memcmp(digest, abc, sizeof digest) == 0);
    const char data[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    sha256_init(&ctx);
    sha256_update(&ctx, data, sizeof data - 1);
    sha256_final(&ctx, digest);
    CHECK(memcmp(digest, multiblock, sizeof digest) == 0);
}

static void test_oaep(void)
{
    rsa_key *key = NULL, *pub = NULL, *imported = NULL;
    uint8_t n[RSA_BYTES], c[RSA_BYTES], c2[RSA_BYTES];
    uint8_t p[RSA_FACTOR_BYTES], q[RSA_FACTOR_BYTES];
    uint8_t msg[RSA_OAEP_MAX], decoded[RSA_OAEP_MAX];
    size_t decoded_size;
    for (size_t i = 0; i < sizeof msg; ++i) msg[i] = (uint8_t)i;

    memset(n, 0xff, sizeof n);
    CHECK(rsa_import_public(&pub, RSA_ENCRYPTION, n) == RSA_INVALID_KEY);
    CHECK(pub == NULL);
    CHECK(rsa_generate(&key, RSA_ENCRYPTION) == RSA_OK);
    CHECK(rsa_export_public(key, n) == RSA_OK);
    CHECK(rsa_import_public(&pub, RSA_ENCRYPTION, n) == RSA_OK);
    CHECK(rsa_export_private(pub, p, q) == RSA_INVALID_ARGUMENT);
    CHECK(rsa_export_private(key, p, q) == RSA_OK);
    CHECK(rsa_import_private(&imported, RSA_ENCRYPTION, p, p) == RSA_INVALID_KEY);
    CHECK(rsa_import_private(&imported, RSA_ENCRYPTION, p, q) == RSA_OK);
    crypt_wipe(p, sizeof p);
    crypt_wipe(q, sizeof q);

    CHECK(rsa_encrypt(pub, msg, sizeof msg, c) == RSA_OK);
    CHECK(rsa_encrypt(pub, msg, sizeof msg, c2) == RSA_OK);
    CHECK(memcmp(c, c2, sizeof c) != 0);
    CHECK(rsa_decrypt(imported, c, sizeof c, decoded, &decoded_size) == RSA_OK);
    CHECK(decoded_size == sizeof msg && memcmp(decoded, msg, sizeof msg) == 0);
    CHECK(rsa_encrypt(pub, msg, sizeof msg + 1, c) == RSA_INVALID_ARGUMENT);
    CHECK(rsa_decrypt(pub, c, sizeof c, decoded, &decoded_size) == RSA_INVALID_ARGUMENT);

    memcpy(c2, c, sizeof c);
    c2[sizeof c2 - 1] ^= 1u;
    CHECK(rsa_decrypt(key, c2, sizeof c2, decoded, &decoded_size) == RSA_REJECTED);
    CHECK(decoded_size == 0 && memcmp(decoded, msg, sizeof msg) == 0);
    CHECK(rsa_decrypt(key, c, sizeof c - 1, decoded, &decoded_size) == RSA_REJECTED);
    CHECK(rsa_decrypt(key, n, sizeof n, decoded, &decoded_size) == RSA_REJECTED);
    memset(c2, 0, sizeof c2);
    CHECK(rsa_decrypt(key, c2, sizeof c2, decoded, &decoded_size) == RSA_REJECTED);

    CHECK(rsa_encrypt(pub, NULL, 0, c) == RSA_OK);
    CHECK(rsa_decrypt(key, c, sizeof c, decoded, &decoded_size) == RSA_OK);
    CHECK(decoded_size == 0);
    CHECK(rsa_sign(key, NULL, 0, c) == RSA_INVALID_ARGUMENT);
    rsa_free(imported);
    rsa_free(pub);
    rsa_free(key);
}

static void test_pss(void)
{
    rsa_key *key = NULL, *pub = NULL;
    uint8_t n[RSA_BYTES], sig[RSA_BYTES], second[RSA_BYTES];
    const char msg[] = "example";
    CHECK(rsa_generate(&key, RSA_SIGNATURE) == RSA_OK);
    CHECK(rsa_export_public(key, n) == RSA_OK);
    CHECK(rsa_import_public(&pub, RSA_SIGNATURE, n) == RSA_OK);
    CHECK(rsa_sign(key, msg, sizeof msg, sig) == RSA_OK);
    CHECK(rsa_sign(key, msg, sizeof msg, second) == RSA_OK);
    CHECK(memcmp(sig, second, sizeof sig) != 0);
    CHECK(rsa_verify(pub, msg, sizeof msg, sig, sizeof sig) == RSA_OK);
    CHECK(rsa_verify(pub, msg, sizeof msg - 1, sig, sizeof sig) == RSA_REJECTED);
    CHECK(rsa_verify(pub, msg, sizeof msg, sig, sizeof sig - 1) == RSA_REJECTED);
    CHECK(rsa_verify(pub, msg, sizeof msg, n, sizeof n) == RSA_REJECTED);
    sig[20] ^= 1;
    CHECK(rsa_verify(pub, msg, sizeof msg, sig, sizeof sig) == RSA_REJECTED);
    CHECK(rsa_sign(pub, msg, sizeof msg, sig) == RSA_INVALID_ARGUMENT);
    CHECK(rsa_encrypt(key, msg, sizeof msg, sig) == RSA_INVALID_ARGUMENT);
    CHECK(rsa_sign(key, NULL, 0, sig) == RSA_OK);
    CHECK(rsa_verify(pub, NULL, 0, sig, sizeof sig) == RSA_OK);
    rsa_free(pub);
    rsa_free(key);
}

int main(void)
{
    test_sha256();
    test_oaep();
    test_pss();
    puts("SHA-256, RSA-OAEP and RSA-PSS tests passed");
    return 0;
}
