#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "bigint.h"

static void secure_wipe(void *v, size_t n)
{
    volatile uint8_t *p = (volatile uint8_t *)v;
    while (n--)
    {
        *p++ = 0;
    }
}

static void bigint_swap(bigint_t *a, bigint_t *b)
{
    bigint_t tmp = *a;
    *a = *b;
    *b = tmp;
}

static void bigint_normalize(bigint_t *b)
{
    while (b->size > 0 && b->limbs[b->size - 1] == 0)
    {
        b->size--;
    }
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bigint_err_t bigint_init(bigint_t *b, size_t cap)
{
    if (!b) return BIGINT_ERR_ARG;

    if (cap == 0) cap = 1;
    if (cap > SIZE_MAX / sizeof(uint32_t)) return BIGINT_ERR_NOMEM;

    b->limbs = calloc(cap, sizeof(uint32_t));
    if (!b->limbs)
    {
        b->size = 0;
        b->cap = 0;
        return BIGINT_ERR_NOMEM;
    }

    b->size = 0;
    b->cap = cap;
    return BIGINT_OK;
}

void bigint_free(bigint_t *b)
{
    if (!b) return;

    if (b->limbs)
    {
        secure_wipe(b->limbs, b->cap * sizeof(uint32_t));
        free(b->limbs);
    }

    b->limbs = NULL;
    b->size = 0;
    b->cap = 0;
}

void bigint_set_zero(bigint_t *b)
{
    if (b && b->limbs)
    {
        memset(b->limbs, 0, b->size * sizeof(uint32_t));
    }
    b->size = 0;
}

bigint_err_t bigint_from_hex(bigint_t *b, const char *hex)
{
    if (!b || !hex) return BIGINT_ERR_ARG;

    if (hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X'))
    {
        hex += 2;
    }

    size_t n = strlen(hex);
    if (n == 0) return BIGINT_ERR_PARSE;

    for (size_t k = 0; k < n; k++)
    {
        if (hex_val(hex[k]) < 0) return BIGINT_ERR_PARSE;
    }

    bigint_t t;
    bigint_err_t err = bigint_init(&t, 1 + (n - 1) / 8);
    if (err != BIGINT_OK) return err;

    for (size_t i = 0; i < t.cap; i++)
    {
        size_t end = n - i * 8;
        size_t start = end > 8 ? end - 8 : 0;

        uint32_t v = 0;
        for (size_t j = start; j < end; j++)
        {
            v = (v << 4) | (uint32_t)hex_val(hex[j]);
        }
        t.limbs[i] = v;
    }

    t.size = t.cap;
    bigint_normalize(&t);

    bigint_swap(b, &t);
    bigint_free(&t);
    return BIGINT_OK;
}

bigint_err_t bigint_add_abs(bigint_t *res, const bigint_t *a, const bigint_t *b)
{
    if (!res || !a || !b) return BIGINT_ERR_ARG;

    size_t n = a->size > b->size ? a->size : b->size;

    bigint_t t;
    bigint_err_t err = bigint_init(&t, n + 1);
    if (err != BIGINT_OK) return err;

    uint64_t carry = 0;
    for (size_t i = 0; i < n; i++)
    {
        uint64_t sum = carry;
        if (i < a->size) sum += a->limbs[i];
        if (i < b->size) sum += b->limbs[i];

        t.limbs[i] = (uint32_t)sum;
        carry = sum >> 32;
    }
    t.limbs[n] = (uint32_t)carry;

    t.size = n + 1;
    bigint_normalize(&t);

    bigint_swap(res, &t);
    bigint_free(&t);
    return BIGINT_OK;
}

int bigint_cmp(const bigint_t *a, const bigint_t *b)
{
    if (a->size != b->size) return a->size > b->size ? 1 : -1;

    for (size_t i = a->size; i-- > 0;)
    {
        if (a->limbs[i] != b->limbs[i]) return a->limbs[i] > b->limbs[i] ? 1 : -1;
    }

    return 0;
}

bigint_err_t bigint_sub_abs(bigint_t *res, const bigint_t *a, const bigint_t *b)
{
    if (!res || !a || !b) return BIGINT_ERR_ARG;
    if (bigint_cmp(a, b) < 0) return BIGINT_ERR_RANGE;

    bigint_t t;
    bigint_err_t err = bigint_init(&t, a->size);
    if (err != BIGINT_OK) return err;

    uint64_t borrow = 0;
    for (size_t i = 0; i < a->size; i++)
    {
        uint64_t sub = (i < b->size) ? b->limbs[i] : 0;

        uint64_t diff = (uint64_t)a->limbs[i] - sub - borrow;

        t.limbs[i] = (uint32_t)diff;
        borrow = diff >> 63;
    }

    t.size = a->size;
    bigint_normalize(&t);

    bigint_swap(res, &t);
    bigint_free(&t);
    return BIGINT_OK;
}

bigint_err_t bigint_mul_school(bigint_t *res, const bigint_t *a, const bigint_t *b)
{
    if (!res || !a || !b) return BIGINT_ERR_ARG;

    bigint_t t;
    bigint_err_t err = bigint_init(&t, a->size + b->size);
    if (err != BIGINT_OK) return err;

    for (size_t i = 0; i < a->size; i++)
    {
        uint64_t carry = 0;
        for (size_t j = 0; j < b->size; j++)
        {

            uint64_t p = (uint64_t)a->limbs[i] * b->limbs[j] + t.limbs[i + j] + carry;

            t.limbs[i + j] = (uint32_t)p;
            carry = p >> 32;
        }

        t.limbs[i + b->size] = (uint32_t)carry;
    }

    t.size = a->size + b->size;
    bigint_normalize(&t);

    bigint_swap(res, &t);
    bigint_free(&t);
    return BIGINT_OK;
}

bigint_err_t bigint_shift_left(bigint_t *res, const bigint_t *a, size_t bits)
{
    if (!res || !a) return BIGINT_ERR_ARG;

    if (a->size == 0) {
        bigint_set_zero(res);
        return BIGINT_OK;
    }
    size_t word_shift = bits / 32;
    unsigned bit_shift = (unsigned)(bits % 32);

    if (word_shift > SIZE_MAX - a->size - 1) return BIGINT_ERR_ARG;
    size_t n = a->size + word_shift + 1;

    bigint_t t;
    bigint_err_t err = bigint_init(&t, n);
    if (err != BIGINT_OK) return err;

    uint64_t carry = 0;
    for (size_t i = 0; i < a->size; i++)
    {
        uint64_t v = ((uint64_t)a->limbs[i] << bit_shift) | carry;

        t.limbs[i + word_shift] = (uint32_t)v;
        carry = v >> 32;
    }
    t.limbs[a->size + word_shift] = (uint32_t)carry;

    t.size = n;
    bigint_normalize(&t);

    bigint_swap(res, &t);
    bigint_free(&t);
    return BIGINT_OK;
}

size_t bigint_bit_len(const bigint_t *a)
{
    if (a->size == 0) return 0;

    uint32_t top = a->limbs[a->size - 1];
    size_t n = 0;

    while (top != 0)
    {
        top >>= 1;
        n++;
    }

    return (a->size - 1) * 32 + n;
}

int bigint_test_bit(const bigint_t *a, size_t i)
{
    size_t limb = i / 32;
    if (limb >= a->size) return 0;

    unsigned shift = (unsigned)(i % 32);
    return (int)((a->limbs[limb] >> shift) & 1u);
}

bigint_err_t bigint_divmod(bigint_t *q, bigint_t *r, const bigint_t *a, const bigint_t *b)
{
    if (!q || !r || !a || !b || q == r ||
        !q->limbs || !r->limbs || !a->limbs || !b->limbs) return BIGINT_ERR_ARG;
    if (b->size == 0) return BIGINT_ERR_DIV0;
    if (b->size == SIZE_MAX) return BIGINT_ERR_NOMEM;

    bigint_t quotient, remainder;
    bigint_err_t err = bigint_init(&quotient, a->size);
    if (err != BIGINT_OK) return err;
    err = bigint_init(&remainder, b->size + 1);
    if (err != BIGINT_OK) {
        bigint_free(&quotient);
        return err;
    }

    for (size_t bit = bigint_bit_len(a); bit-- > 0;) {
        uint32_t carry = (uint32_t)bigint_test_bit(a, bit);
        for (size_t i = 0; i < remainder.size; ++i) {
            uint32_t next = remainder.limbs[i] >> 31;
            remainder.limbs[i] = (remainder.limbs[i] << 1) | carry;
            carry = next;
        }
        if (carry) remainder.limbs[remainder.size++] = carry;
        if (bigint_cmp(&remainder, b) >= 0) {
            uint64_t borrow = 0;
            for (size_t i = 0; i < remainder.size; ++i) {
                uint64_t sub = i < b->size ? b->limbs[i] : 0;
                uint64_t diff = (uint64_t)remainder.limbs[i] - sub - borrow;
                remainder.limbs[i] = (uint32_t)diff;
                borrow = diff >> 63;
            }
            bigint_normalize(&remainder);
            quotient.limbs[bit / 32] |= UINT32_C(1) << (bit % 32);
        }
    }
    quotient.size = a->size;
    bigint_normalize(&quotient);
    bigint_swap(q, &quotient);
    bigint_swap(r, &remainder);
    bigint_free(&quotient);
    bigint_free(&remainder);
    return BIGINT_OK;
}
