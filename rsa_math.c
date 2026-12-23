#define _DARWIN_C_SOURCE
#define _DEFAULT_SOURCE
#include "rsa_internal.h"

#include <stdlib.h>
#include <string.h>
#if defined(__APPLE__)
#include <sys/random.h>
#else
#include <unistd.h>
#endif

enum {
    WORDS = RSA_BYTES / 4,
    HALF = WORDS / 2,
    BLIND_WORDS = 4,
    PUBLIC_E = 65537,
    PRIME_TRIALS = 16384,
    MR_ROUNDS = 64
};

typedef struct {
    uint32_t modulus[WORDS];
    uint32_t one[WORDS];
    uint32_t r2[WORDS];
    size_t words;
    uint32_t factor;
} mont_ctx;

struct rsa_key {
    mont_ctx mont;
    uint32_t d[WORDS], phi[WORDS];
    uint32_t p[HALF], q[HALF];
    rsa_usage usage;
    int has_private;
};

rsa_status rsa_random(void *buffer, size_t size)
{
    uint8_t *dst = buffer;
    size_t offset = 0;
    while (offset < size) {
        size_t count = size - offset;
        if (count > 256) count = 256;
        if (getentropy(dst + offset, count) != 0) {
            crypt_wipe(buffer, size);
            return RSA_RANDOM_FAILURE;
        }
        offset += count;
    }
    return RSA_OK;
}

static void decode(uint32_t *words, const uint8_t *bytes, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        const uint8_t *p = bytes + 4 * (n - 1 - i);
        words[i] = (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
                   (uint32_t)p[2] << 8 | p[3];
    }
}

static void encode(uint8_t *bytes, const uint32_t *words, size_t n)
{
    for (size_t i = 0; i < 4 * n; ++i)
        bytes[4 * n - 1 - i] = (uint8_t)(words[i / 4] >> (8 * (i % 4)));
}

static uint32_t subtract(uint32_t *out, const uint32_t *a,
                         const uint32_t *b, size_t n)
{
    uint64_t borrow = 0;
    for (size_t i = 0; i < n; ++i) {
        uint64_t v = (uint64_t)a[i] - b[i] - borrow;
        out[i] = (uint32_t)v;
        borrow = v >> 63;
    }
    return (uint32_t)borrow;
}

static uint32_t different(const uint32_t *a, const uint32_t *b, size_t n)
{
    uint32_t difference = 0;
    for (size_t i = 0; i < n; ++i) difference |= a[i] ^ b[i];
    return rsa_nonzero(difference);
}

static void select_words(uint32_t *out, const uint32_t *zero,
                         const uint32_t *one, size_t n, uint32_t bit)
{
    uint32_t mask = rsa_mask(bit);
    for (size_t i = 0; i < n; ++i)
        out[i] = zero[i] ^ ((zero[i] ^ one[i]) & mask);
}

static uint32_t reduce_once(uint32_t *out, const uint32_t *x, uint32_t high,
                            const mont_ctx *ctx)
{
    uint32_t reduced[WORDS];
    uint32_t borrow = subtract(reduced, x, ctx->modulus, ctx->words);
    uint32_t reduce = rsa_nonzero(high) | (borrow ^ 1u);
    select_words(out, x, reduced, ctx->words, reduce);
    crypt_wipe(reduced, sizeof reduced);
    return reduce;
}

static void product(uint32_t *out, const uint32_t *a, size_t na,
                    const uint32_t *b, size_t nb)
{
    memset(out, 0, (na + nb) * sizeof *out);
    for (size_t i = 0; i < na; ++i) {
        uint64_t carry = 0;
        for (size_t j = 0; j < nb; ++j) {
            uint64_t v = (uint64_t)a[i] * b[j] + out[i + j] + carry;
            out[i + j] = (uint32_t)v;
            carry = v >> 32;
        }
        out[i + nb] = (uint32_t)carry;
    }
}

static void mont_mul(uint32_t *out, const uint32_t *a, const uint32_t *b,
                     const mont_ctx *ctx)
{
    uint32_t t[2 * WORDS + 1];
    size_t n = ctx->words;
    product(t, a, n, b, n);
    t[2 * n] = 0;
    for (size_t i = 0; i < n; ++i) {
        uint32_t digit = t[i] * ctx->factor;
        uint64_t carry = 0;
        for (size_t j = 0; j < n; ++j) {
            uint64_t v = (uint64_t)digit * ctx->modulus[j] + t[i + j] + carry;
            t[i + j] = (uint32_t)v;
            carry = v >> 32;
        }
        for (size_t j = i + n; j <= 2 * n; ++j) {
            uint64_t v = (uint64_t)t[j] + carry;
            t[j] = (uint32_t)v;
            carry = v >> 32;
        }
    }
    reduce_once(out, t + n, t[2 * n], ctx);
    crypt_wipe(t, sizeof t);
}

static void double_mod(uint32_t *x, const mont_ctx *ctx)
{
    uint32_t carry = 0;
    for (size_t i = 0; i < ctx->words; ++i) {
        uint32_t next = x[i] >> 31;
        x[i] = (x[i] << 1) | carry;
        carry = next;
    }
    reduce_once(x, x, carry, ctx);
}

static void mont_init(mont_ctx *ctx, const uint32_t *modulus, size_t n)
{
    ctx->words = n;
    memcpy(ctx->modulus, modulus, n * sizeof *modulus);
    uint32_t x = 1;
    for (size_t i = 0; i < 5; ++i) x *= 2u - modulus[0] * x;
    ctx->factor = 0u - x;
    memset(ctx->r2, 0, sizeof ctx->r2);
    ctx->r2[0] = 1;
    for (size_t i = 0; i < 32 * n; ++i) double_mod(ctx->r2, ctx);
    memcpy(ctx->one, ctx->r2, n * sizeof *modulus);
    for (size_t i = 0; i < 32 * n; ++i) double_mod(ctx->r2, ctx);
}

static void pow_mont(uint32_t *out, const uint32_t *base,
                     const uint32_t *exponent, size_t bits, const mont_ctx *ctx)
{
    uint32_t acc[WORDS], power[WORDS], candidate[WORDS];
    mont_mul(power, base, ctx->r2, ctx);
    memcpy(acc, ctx->one, ctx->words * sizeof *acc);
    for (size_t i = bits; i-- > 0;) {
        mont_mul(acc, acc, acc, ctx);
        mont_mul(candidate, acc, power, ctx);
        select_words(acc, acc, candidate, ctx->words,
                      (exponent[i / 32] >> (i % 32)) & 1u);
    }
    memcpy(out, acc, ctx->words * sizeof *acc);
    crypt_wipe(acc, sizeof acc);
    crypt_wipe(power, sizeof power);
    crypt_wipe(candidate, sizeof candidate);
}

static void pow_public(uint32_t *out, const uint32_t *base, const mont_ctx *ctx)
{
    const uint32_t one[WORDS] = {1};
    uint32_t power[WORDS], acc[WORDS];
    mont_mul(power, base, ctx->r2, ctx);
    memcpy(acc, power, ctx->words * sizeof *acc);
    for (size_t i = 0; i < 16; ++i) mont_mul(acc, acc, acc, ctx);
    mont_mul(acc, acc, power, ctx);
    mont_mul(out, acc, one, ctx);
    crypt_wipe(power, sizeof power);
    crypt_wipe(acc, sizeof acc);
}

static uint32_t remainder_small(const uint32_t *x, size_t n, uint32_t divisor)
{
    uint64_t rem = 0;
    for (size_t i = n; i-- > 0;) rem = ((rem << 32) | x[i]) % divisor;
    return (uint32_t)rem;
}

static int has_small_factor(const uint32_t *value, size_t words)
{
    static const uint16_t primes[] = {
        3,5,7,11,13,17,19,23,29,31,37,41,43,47,53,59,61,67,71,73,79,83,89,97,
        101,103,107,109,113,127,131,137,139,149,151,157,163,167,173,179,181,
        191,193,197,199,211,223,227,229,233,239,241,251,257,263,269,271,277,
        281,283,293,307,311,313,317,331,337,347,349,353,359,367,373,379,383,
        389,397,401,409,419,421,431,433,439,443,449,457,461,463,467,479,487,
        491,499,503,509,521,523,541,547,557,563,569,571,577,587,593,599,601,
        607,613,617,619,631,641,643,647,653,659,661,673,677,683,691,701,709
    };
    for (size_t i = 0; i < sizeof primes / sizeof *primes; ++i)
        if (remainder_small(value, words, primes[i]) == 0) return 1;
    return 0;
}

static rsa_status probable_prime(const uint32_t p[HALF])
{
    if ((p[HALF - 1] >> 31) == 0 || (p[0] & 1u) == 0 ||
        remainder_small(p, HALF, PUBLIC_E) == 1) return RSA_INVALID_KEY;
    if (has_small_factor(p, HALF)) return RSA_INVALID_KEY;

    uint32_t exponent[HALF], upper[HALF], negative_one[HALF], witness[HALF];
    uint32_t x[HALF], scratch[HALF];
    const uint32_t two[HALF] = {2};
    uint8_t random_bytes[RSA_FACTOR_BYTES];
    mont_ctx ctx;
    mont_init(&ctx, p, HALF);

    memcpy(upper, p, sizeof upper);
    upper[0] ^= 1u;
    memcpy(exponent, upper, sizeof exponent);
    subtract(negative_one, p, ctx.one, HALF);
    size_t shifts = 0;
    while ((exponent[0] & 1u) == 0) {
        uint32_t carry = 0;
        for (size_t i = HALF; i-- > 0;) {
            uint32_t next = exponent[i] << 31;
            exponent[i] = (exponent[i] >> 1) | carry;
            carry = next;
        }
        ++shifts;
    }

    rsa_status status = RSA_OK;
    for (size_t round = 0; round < MR_ROUNDS; ++round) {
        unsigned attempts = 0;
        do {
            if (++attempts > 256) {
                status = RSA_RANDOM_FAILURE;
                goto done;
            }
            status = rsa_random(random_bytes, sizeof random_bytes);
            if (status != RSA_OK) goto done;
            decode(witness, random_bytes, HALF);
        } while (subtract(scratch, witness, upper, HALF) == 0 ||
                 subtract(scratch, witness, two, HALF) == 1);
        pow_mont(x, witness, exponent, 32 * HALF, &ctx);
        if (!different(x, ctx.one, HALF) || !different(x, negative_one, HALF)) continue;

        size_t j = 1;
        for (; j < shifts; ++j) {
            mont_mul(x, x, x, &ctx);
            if (!different(x, negative_one, HALF)) break;
            if (!different(x, ctx.one, HALF)) {
                j = shifts;
                break;
            }
        }
        if (j == shifts) {
            status = RSA_INVALID_KEY;
            break;
        }
    }
done:
    crypt_wipe(&ctx, sizeof ctx);
    crypt_wipe(exponent, sizeof exponent);
    crypt_wipe(upper, sizeof upper);
    crypt_wipe(negative_one, sizeof negative_one);
    crypt_wipe(witness, sizeof witness);
    crypt_wipe(x, sizeof x);
    crypt_wipe(scratch, sizeof scratch);
    crypt_wipe(random_bytes, sizeof random_bytes);
    return status;
}

static rsa_status generate_prime(uint32_t prime[HALF], unsigned *remaining)
{
    uint8_t bytes[RSA_FACTOR_BYTES];
    rsa_status status = RSA_RANDOM_FAILURE;
    while (*remaining != 0) {
        --*remaining;
        status = rsa_random(bytes, sizeof bytes);
        if (status != RSA_OK) break;
        bytes[0] |= 0xc0u;
        bytes[sizeof bytes - 1] |= 1u;
        decode(prime, bytes, HALF);
        status = probable_prime(prime);
        if (status != RSA_INVALID_KEY) break;
    }
    crypt_wipe(bytes, sizeof bytes);
    return status == RSA_INVALID_KEY ? RSA_RANDOM_FAILURE : status;
}

static int separated(const uint32_t *p, const uint32_t *q)
{
    const size_t word = (32 * HALF - 100) / 32;
    const uint32_t bit = UINT32_C(1) << ((32 * HALF - 100) % 32);
    uint32_t delta[HALF], reverse[HALF], bound[HALF] = {0};
    uint32_t borrow = subtract(delta, p, q, HALF);
    subtract(reverse, q, p, HALF);
    select_words(delta, delta, reverse, HALF, borrow);
    bound[word] = bit;
    int ok = (int)subtract(reverse, bound, delta, HALF);
    crypt_wipe(delta, sizeof delta);
    crypt_wipe(reverse, sizeof reverse);
    return ok;
}

static int valid_constructor(rsa_key **out, rsa_usage usage)
{
    return out && !*out && (usage == RSA_ENCRYPTION || usage == RSA_SIGNATURE);
}

static rsa_status construct_private(rsa_key **out, rsa_usage usage,
                                    const uint32_t *p, const uint32_t *q)
{
    uint32_t n[WORDS], p1[HALF], q1[HALF], numerator[WORDS + 1];
    product(n, p, HALF, q, HALF);
    if ((n[WORDS - 1] >> 31) == 0) {
        crypt_wipe(n, sizeof n);
        return RSA_INVALID_KEY;
    }
    rsa_key *key = calloc(1, sizeof *key);
    if (!key) {
        crypt_wipe(n, sizeof n);
        return RSA_NO_MEMORY;
    }
    memcpy(key->p, p, sizeof key->p);
    memcpy(key->q, q, sizeof key->q);
    memcpy(p1, p, sizeof p1);
    memcpy(q1, q, sizeof q1);
    p1[0] ^= 1u;
    q1[0] ^= 1u;
    product(key->phi, p1, HALF, q1, HALF);

    uint64_t inverse = 1;
    uint64_t base = remainder_small(key->phi, WORDS, PUBLIC_E);
    for (unsigned i = PUBLIC_E - 2; i; i >>= 1) {
        if (i & 1u) inverse = (inverse * base) % PUBLIC_E;
        base = (base * base) % PUBLIC_E;
    }
    uint32_t k = PUBLIC_E - (uint32_t)inverse;
    product(numerator, key->phi, WORDS, &k, 1);

    ++numerator[0];
    uint64_t rem = numerator[WORDS];
    for (size_t i = WORDS; i-- > 0;) {
        uint64_t v = (rem << 32) | numerator[i];
        key->d[i] = (uint32_t)(v / PUBLIC_E);
        rem = v % PUBLIC_E;
    }
    mont_init(&key->mont, n, WORDS);
    key->has_private = 1;
    key->usage = usage;

    crypt_wipe(p1, sizeof p1);
    crypt_wipe(q1, sizeof q1);
    crypt_wipe(numerator, sizeof numerator);
    crypt_wipe(n, sizeof n);
    if (rem != 0) {
        rsa_free(key);
        return RSA_INVALID_KEY;
    }
    uint8_t challenge[RSA_BYTES] = {0}, response[RSA_BYTES];
    challenge[RSA_BYTES - 1] = 2;
    rsa_status status = rsa_private_operation(key, challenge, response);
    crypt_wipe(response, sizeof response);
    if (status != RSA_OK) {
        rsa_free(key);
        return status == RSA_REJECTED ? RSA_INVALID_KEY : status;
    }
    *out = key;
    return RSA_OK;
}

rsa_status rsa_generate(rsa_key **out, rsa_usage usage)
{
    if (!valid_constructor(out, usage)) return RSA_INVALID_ARGUMENT;
    uint32_t p[HALF], q[HALF];
    unsigned p_trials = PRIME_TRIALS, q_trials = PRIME_TRIALS;
    rsa_status status = generate_prime(p, &p_trials);
    if (status == RSA_OK) {
        do {
            status = generate_prime(q, &q_trials);
        } while (status == RSA_OK && !separated(p, q));
        if (status == RSA_OK) status = construct_private(out, usage, p, q);
    }
    crypt_wipe(p, sizeof p);
    crypt_wipe(q, sizeof q);
    return status;
}

rsa_status rsa_import_public(rsa_key **out, rsa_usage usage,
                             const uint8_t modulus[RSA_BYTES])
{
    if (!valid_constructor(out, usage) || !modulus) return RSA_INVALID_ARGUMENT;
    if (!(modulus[0] & 0x80u) || !(modulus[RSA_BYTES - 1] & 1u)) return RSA_INVALID_KEY;
    uint32_t n[WORDS];
    decode(n, modulus, WORDS);
    if (has_small_factor(n, WORDS) || remainder_small(n, WORDS, PUBLIC_E) == 0) return RSA_INVALID_KEY;
    rsa_key *key = calloc(1, sizeof *key);
    if (!key) return RSA_NO_MEMORY;
    mont_init(&key->mont, n, WORDS);
    key->usage = usage;
    *out = key;
    return RSA_OK;
}

rsa_status rsa_import_private(rsa_key **out, rsa_usage usage,
                              const uint8_t p_bytes[RSA_FACTOR_BYTES],
                              const uint8_t q_bytes[RSA_FACTOR_BYTES])
{
    if (!valid_constructor(out, usage) || !p_bytes || !q_bytes) return RSA_INVALID_ARGUMENT;
    uint32_t p[HALF], q[HALF];
    decode(p, p_bytes, HALF);
    decode(q, q_bytes, HALF);
    rsa_status status = RSA_INVALID_KEY;
    if (separated(p, q)) status = probable_prime(p);
    if (status == RSA_OK) status = probable_prime(q);
    if (status == RSA_OK) status = construct_private(out, usage, p, q);
    crypt_wipe(p, sizeof p);
    crypt_wipe(q, sizeof q);
    return status;
}

rsa_status rsa_export_public(const rsa_key *key, uint8_t modulus[RSA_BYTES])
{
    if (!key || !modulus) return RSA_INVALID_ARGUMENT;
    encode(modulus, key->mont.modulus, WORDS);
    return RSA_OK;
}

rsa_status rsa_export_private(const rsa_key *key, uint8_t p[RSA_FACTOR_BYTES],
                              uint8_t q[RSA_FACTOR_BYTES])
{
    if (!key || !key->has_private || !p || !q) return RSA_INVALID_ARGUMENT;
    encode(p, key->p, HALF);
    encode(q, key->q, HALF);
    return RSA_OK;
}

void rsa_free(rsa_key *key)
{
    if (key) {
        crypt_wipe(key, sizeof *key);
        free(key);
    }
}

int rsa_key_allows(const rsa_key *key, rsa_usage usage, int require_private)
{
    return key && key->usage == usage && (!require_private || key->has_private);
}

rsa_status rsa_public_operation(const rsa_key *key, const uint8_t input[RSA_BYTES],
                                uint8_t output[RSA_BYTES])
{
    uint32_t value[WORDS];
    decode(value, input, WORDS);
    uint32_t out_of_range = reduce_once(value, value, 0, &key->mont);
    if (!out_of_range) {
        pow_public(value, value, &key->mont);
        encode(output, value, WORDS);
    }
    crypt_wipe(value, sizeof value);
    return out_of_range ? RSA_REJECTED : RSA_OK;
}

static rsa_status random_residue(uint32_t out[WORDS], const mont_ctx *ctx)
{
    uint8_t bytes[RSA_BYTES];
    uint32_t reduced[WORDS];
    const uint32_t zero[WORDS] = {0};
    rsa_status status = RSA_RANDOM_FAILURE;
    for (unsigned attempts = 0; attempts < 256; ++attempts) {
        if (rsa_random(bytes, sizeof bytes) != RSA_OK) break;
        decode(out, bytes, WORDS);
        if (subtract(reduced, out, ctx->modulus, WORDS) &&
            different(out, zero, WORDS)) {
            status = RSA_OK;
            break;
        }
    }
    crypt_wipe(bytes, sizeof bytes);
    crypt_wipe(reduced, sizeof reduced);
    return status;
}

static void exponent_blind(uint32_t out[WORDS + BLIND_WORDS + 1],
                           const uint8_t bytes[4 * BLIND_WORDS],
                           const uint32_t phi[WORDS], const uint32_t addend[WORDS])
{
    uint32_t blind[BLIND_WORDS];
    decode(blind, bytes, BLIND_WORDS);

    product(out, phi, WORDS, blind, BLIND_WORDS);
    out[WORDS + BLIND_WORDS] = 0;
    uint64_t carry = 0;
    for (size_t i = 0; i < WORDS + BLIND_WORDS + 1; ++i) {
        uint64_t word = i < WORDS ? (uint64_t)addend[i] + phi[i] : 0;
        uint64_t sum = (uint64_t)out[i] + word + carry;
        out[i] = (uint32_t)sum;
        carry = sum >> 32;
    }
    crypt_wipe(blind, sizeof blind);
}

rsa_status rsa_private_operation(const rsa_key *key, const uint8_t input[RSA_BYTES],
                                 uint8_t output[RSA_BYTES])
{
    const uint32_t one[WORDS] = {1};
    const mont_ctx *ctx = &key->mont;
    uint8_t random_bytes[8 * BLIND_WORDS];
    uint32_t residue[WORDS], inverse[WORDS], factor[WORDS], exponent[WORDS + BLIND_WORDS + 1];
    uint32_t value[WORDS], result[WORDS], check[WORDS];
    rsa_status status = rsa_random(random_bytes, sizeof random_bytes);
    if (status == RSA_OK) status = random_residue(residue, ctx);
    if (status != RSA_OK) goto done;

    subtract(inverse, key->phi, one, WORDS);
    exponent_blind(exponent, random_bytes, key->phi, inverse);
    pow_mont(inverse, residue, exponent, 32 * (WORDS + BLIND_WORDS) + 1, ctx);
    pow_public(factor, residue, ctx);
    mont_mul(factor, factor, ctx->r2, ctx);

    decode(value, input, WORDS);
    uint32_t bad = reduce_once(value, value, 0, ctx);
    mont_mul(result, value, factor, ctx);
    exponent_blind(exponent, random_bytes + 4 * BLIND_WORDS, key->phi, key->d);
    pow_mont(result, result, exponent, 32 * (WORDS + BLIND_WORDS) + 1, ctx);
    mont_mul(result, result, inverse, ctx);
    mont_mul(result, result, one, ctx);
    pow_public(check, result, ctx);
    bad |= different(check, value, WORDS);

    mont_mul(check, residue, inverse, ctx);
    bad |= different(check, one, WORDS);
    uint32_t mask = rsa_mask(bad ^ 1u);
    for (size_t i = 0; i < WORDS; ++i) result[i] &= mask;
    encode(output, result, WORDS);
    status = bad ? RSA_REJECTED : RSA_OK;
done:
    crypt_wipe(random_bytes, sizeof random_bytes);
    crypt_wipe(residue, sizeof residue);
    crypt_wipe(inverse, sizeof inverse);
    crypt_wipe(factor, sizeof factor);
    crypt_wipe(exponent, sizeof exponent);
    crypt_wipe(value, sizeof value);
    crypt_wipe(result, sizeof result);
    crypt_wipe(check, sizeof check);
    return status;
}
