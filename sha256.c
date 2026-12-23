#include "sha256.h"
#include <string.h>

static const uint32_t round_constants[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

void crypt_wipe(void *data, size_t size)
{
    volatile uint8_t *bytes = data;
    while (size-- != 0) *bytes++ = 0;
}

static uint32_t rotate_right(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32 - n));
}

static void compress(sha256_ctx *ctx)
{
    uint32_t w[64];
    for (size_t i = 0; i < 16; ++i) {
        const uint8_t *p = ctx->block + 4 * i;
        w[i] = (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
               (uint32_t)p[2] << 8 | p[3];
    }
    for (size_t i = 16; i < 64; ++i) {
        uint32_t x = w[i - 15], y = w[i - 2];
        uint32_t s0 = rotate_right(x, 7) ^ rotate_right(x, 18) ^ (x >> 3);
        uint32_t s1 = rotate_right(y, 17) ^ rotate_right(y, 19) ^ (y >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = ctx->state[0], b = ctx->state[1];
    uint32_t c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5];
    uint32_t g = ctx->state[6], h = ctx->state[7];
    for (size_t i = 0; i < 64; ++i) {
        uint32_t sum1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25);
        uint32_t choose = (e & f) ^ (~e & g);
        uint32_t t1 = h + sum1 + choose + round_constants[i] + w[i];
        uint32_t sum0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22);
        uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = sum0 + majority;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b;
    ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f;
    ctx->state[6] += g; ctx->state[7] += h;
    crypt_wipe(w, sizeof w);
}

void sha256_init(sha256_ctx *ctx)
{
    *ctx = (sha256_ctx){.state = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    }};
}

void sha256_update(sha256_ctx *ctx, const void *data, size_t size)
{
    const uint8_t *bytes = data;
    while (size != 0) {
        size_t offset = (size_t)(ctx->bytes % 64);
        size_t take = 64 - offset;
        if (take > size) take = size;
        memcpy(ctx->block + offset, bytes, take);
        ctx->bytes += take;
        if (offset + take == 64) compress(ctx);
        bytes += take;
        size -= take;
    }
}

void sha256_final(sha256_ctx *ctx, uint8_t digest[32])
{
    uint64_t bits = ctx->bytes * 8;
    size_t offset = (size_t)(ctx->bytes % 64);
    ctx->block[offset++] = 0x80;
    if (offset > 56) {
        memset(ctx->block + offset, 0, 64 - offset);
        compress(ctx);
        offset = 0;
    }
    memset(ctx->block + offset, 0, 56 - offset);
    for (size_t i = 0; i < 8; ++i) ctx->block[63 - i] = (uint8_t)(bits >> (8 * i));
    compress(ctx);
    for (size_t i = 0; i < 32; ++i)
        digest[i] = (uint8_t)(ctx->state[i / 4] >> (8 * (3 - i % 4)));
    crypt_wipe(ctx, sizeof *ctx);
}
