#ifndef BIGINT_H
#define BIGINT_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t *limbs;
    size_t size;
    size_t cap;
} bigint_t;

typedef enum {
    BIGINT_OK = 0,
    BIGINT_ERR_ARG   =    -1,
    BIGINT_ERR_NOMEM =    -2,
    BIGINT_ERR_RANGE =    -3,
    BIGINT_ERR_PARSE =    -4,
    BIGINT_ERR_DIV0  =    -5,
} bigint_err_t;

bigint_err_t bigint_init(bigint_t *b, size_t cap);

void bigint_free(bigint_t *b);
void bigint_set_zero(bigint_t *b);

bigint_err_t bigint_from_hex(bigint_t *b, const char *hex);

bigint_err_t bigint_add_abs(bigint_t *res, const bigint_t *a, const bigint_t *b);
bigint_err_t bigint_sub_abs(bigint_t *res, const bigint_t *a, const bigint_t *b);

int bigint_cmp(const bigint_t *a, const bigint_t *b);
bigint_err_t bigint_mul_school(bigint_t *res, const bigint_t *a, const bigint_t *b);
bigint_err_t bigint_shift_left(bigint_t *res, const bigint_t *a, size_t bits);

size_t bigint_bit_len(const bigint_t *a);

int bigint_test_bit(const bigint_t *a, size_t i);

bigint_err_t bigint_divmod(bigint_t *q, bigint_t *r, const bigint_t *a, const bigint_t *b);

#endif
