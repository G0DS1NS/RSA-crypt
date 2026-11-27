#include <stdio.h>
#include <string.h>

#include "bigint.h"

static int failures = 0;

#define CHECK(cond)                                                        \
    do {                                                                   \
        if (!(cond)) {                                                     \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
            failures++;                                                    \
        }                                                                  \
    } while (0)

static void expect_hex(const bigint_t *v, const char *want)
{
    if (v->size == 0)
    {
        CHECK(strcmp(want, "0") == 0);
        return;
    }

    char buf[9];
    size_t pos = 0;
    int first = 1;
    char out[256] = {0};

    for (size_t i = v->size; i-- > 0;)
    {
        if (first)
        {
            snprintf(buf, sizeof buf, "%x", (unsigned)v->limbs[i]);
            first = 0;
        }
        else
        {
            snprintf(buf, sizeof buf, "%08x", (unsigned)v->limbs[i]);
        }
        size_t len = strlen(buf);
        if (len >= sizeof out - pos) {
            CHECK(0);
            return;
        }
        memcpy(out + pos, buf, len);
        pos += len;
    }
    out[pos] = '\0';

    if (strcmp(out, want) != 0)
    {
        fprintf(stderr, "hex mismatch: got %s want %s\n", out, want);
        failures++;
    }
}

static void test_parse(void)
{
    bigint_t a;
    CHECK(bigint_init(&a, 0) == BIGINT_OK);

    CHECK(bigint_from_hex(&a, "ffffffff") == BIGINT_OK);
    CHECK(a.size == 1);
    expect_hex(&a, "ffffffff");

    CHECK(bigint_from_hex(&a, "100000000") == BIGINT_OK);
    CHECK(a.size == 2);
    expect_hex(&a, "100000000");

    CHECK(bigint_from_hex(&a, "0x000000000000001") == BIGINT_OK);
    CHECK(a.size == 1);
    expect_hex(&a, "1");

    CHECK(bigint_from_hex(&a, "0") == BIGINT_OK);
    CHECK(a.size == 0);

    CHECK(bigint_from_hex(&a, "") == BIGINT_ERR_PARSE);
    CHECK(bigint_from_hex(&a, "xyz") == BIGINT_ERR_PARSE);
    CHECK(bigint_from_hex(&a, "12g4") == BIGINT_ERR_PARSE);
    CHECK(bigint_from_hex(&a, NULL) == BIGINT_ERR_ARG);

    bigint_free(&a);
}

static void test_cmp(void)
{
    bigint_t a, b;
    CHECK(bigint_init(&a, 0) == BIGINT_OK);
    CHECK(bigint_init(&b, 0) == BIGINT_OK);

    CHECK(bigint_from_hex(&a, "10000001") == BIGINT_OK);
    CHECK(bigint_from_hex(&b, "10000000") == BIGINT_OK);
    CHECK(bigint_cmp(&a, &b) == 1);
    CHECK(bigint_cmp(&b, &a) == -1);
    CHECK(bigint_cmp(&a, &a) == 0);

    CHECK(bigint_from_hex(&b, "100000000") == BIGINT_OK);
    CHECK(bigint_cmp(&a, &b) == -1);

    bigint_free(&a);
    bigint_free(&b);
}

static void test_add_sub(void)
{
    bigint_t a, b, r;
    CHECK(bigint_init(&a, 0) == BIGINT_OK);
    CHECK(bigint_init(&b, 0) == BIGINT_OK);
    CHECK(bigint_init(&r, 0) == BIGINT_OK);

    CHECK(bigint_from_hex(&a, "ffffffff") == BIGINT_OK);
    CHECK(bigint_from_hex(&b, "1") == BIGINT_OK);

    CHECK(bigint_add_abs(&r, &a, &b) == BIGINT_OK);
    expect_hex(&r, "100000000");
    CHECK(r.size == 2);

    CHECK(bigint_sub_abs(&r, &r, &b) == BIGINT_OK);
    expect_hex(&r, "ffffffff");
    CHECK(r.size == 1);

    CHECK(bigint_sub_abs(&r, &b, &a) == BIGINT_ERR_RANGE);
    expect_hex(&r, "ffffffff");

    CHECK(bigint_add_abs(&a, &a, &a) == BIGINT_OK);
    expect_hex(&a, "1fffffffe");

    CHECK(bigint_sub_abs(&a, &a, &a) == BIGINT_OK);
    CHECK(a.size == 0);

    bigint_free(&a);
    bigint_free(&b);
    bigint_free(&r);
}

static void test_mul(void)
{
    bigint_t a, b, r;
    CHECK(bigint_init(&a, 0) == BIGINT_OK);
    CHECK(bigint_init(&b, 0) == BIGINT_OK);
    CHECK(bigint_init(&r, 0) == BIGINT_OK);

    CHECK(bigint_from_hex(&a, "ffffffff") == BIGINT_OK);
    CHECK(bigint_mul_school(&r, &a, &a) == BIGINT_OK);
    expect_hex(&r, "fffffffe00000001");

    CHECK(bigint_from_hex(&b, "0") == BIGINT_OK);
    CHECK(bigint_mul_school(&r, &a, &b) == BIGINT_OK);
    CHECK(r.size == 0);

    CHECK(bigint_from_hex(&b, "123456789abcdef0fedcba9876543210") == BIGINT_OK);
    CHECK(bigint_from_hex(&a, "fedcba98765432100123456789abcdef") == BIGINT_OK);
    CHECK(bigint_mul_school(&r, &a, &b) == BIGINT_OK);

    expect_hex(&r, "121fa00ad77d7423213d0003e234949aaa6c876160ec6a522236d88fe5618cf0");

    bigint_free(&a);
    bigint_free(&b);
    bigint_free(&r);
}

static void test_shift(void)
{
    bigint_t a, r;
    CHECK(bigint_init(&a, 0) == BIGINT_OK);
    CHECK(bigint_init(&r, 0) == BIGINT_OK);

    CHECK(bigint_from_hex(&a, "1") == BIGINT_OK);
    CHECK(bigint_shift_left(&r, &a, 33) == BIGINT_OK);
    expect_hex(&r, "200000000");

    CHECK(bigint_shift_left(&r, &a, 0) == BIGINT_OK);
    expect_hex(&r, "1");

    CHECK(bigint_from_hex(&a, "80000000") == BIGINT_OK);
    CHECK(bigint_shift_left(&r, &a, 1) == BIGINT_OK);
    expect_hex(&r, "100000000");

    CHECK(bigint_from_hex(&a, "0") == BIGINT_OK);
    CHECK(bigint_shift_left(&r, &a, 100) == BIGINT_OK);
    CHECK(r.size == 0);

    bigint_free(&a);
    bigint_free(&r);
}

static void test_bit_len(void)
{
    static const struct { const char *hex; size_t want; } cases[] = {
        {"0", 0},
        {"1", 1},
        {"5", 3},
        {"ff", 8},
        {"100", 9},
        {"500000", 23},
        {"ffffffff", 32},
        {"100000000", 33},
        {"500000001", 35},
        {"50000000000000000", 67},
    };

    bigint_t a;
    CHECK(bigint_init(&a, 0) == BIGINT_OK);

    for (size_t k = 0; k < sizeof cases / sizeof cases[0]; k++)
    {
        CHECK(bigint_from_hex(&a, cases[k].hex) == BIGINT_OK);
        if (bigint_bit_len(&a) != cases[k].want)
        {
            fprintf(stderr, "bit_len(%s) = %zu, want %zu\n", cases[k].hex,
                    bigint_bit_len(&a), cases[k].want);
            failures++;
        }
    }

    bigint_free(&a);
}

static void test_test_bit(void)
{
    bigint_t a;
    CHECK(bigint_init(&a, 0) == BIGINT_OK);

    CHECK(bigint_from_hex(&a, "500000") == BIGINT_OK);
    for (size_t i = 0; i < 40; i++)
    {
        int want = (i == 20 || i == 22) ? 1 : 0;
        if (bigint_test_bit(&a, i) != want)
        {
            fprintf(stderr, "test_bit(0x500000, %zu) wrong\n", i);
            failures++;
        }
    }

    CHECK(bigint_from_hex(&a, "100000000") == BIGINT_OK);
    CHECK(bigint_test_bit(&a, 31) == 0);
    CHECK(bigint_test_bit(&a, 32) == 1);
    CHECK(bigint_test_bit(&a, 33) == 0);

    CHECK(bigint_test_bit(&a, 1000) == 0);
    CHECK(bigint_test_bit(&a, (size_t)1 << 40) == 0);
    CHECK(bigint_test_bit(&a, (size_t)-1) == 0);

    CHECK(bigint_from_hex(&a, "0") == BIGINT_OK);
    CHECK(bigint_test_bit(&a, 0) == 0);

    bigint_free(&a);
}

static void test_divmod(void)
{
    bigint_t a, b, q, r;
    CHECK(bigint_init(&a, 0) == BIGINT_OK);
    CHECK(bigint_init(&b, 0) == BIGINT_OK);
    CHECK(bigint_init(&q, 0) == BIGINT_OK);
    CHECK(bigint_init(&r, 0) == BIGINT_OK);

    CHECK(bigint_from_hex(&a, "ffffffffffffffff00000005") == BIGINT_OK);
    CHECK(bigint_from_hex(&b, "100000001") == BIGINT_OK);
    CHECK(bigint_divmod(&q, &r, &a, &b) == BIGINT_OK);
    expect_hex(&q, "ffffffff00000000");
    expect_hex(&r, "5");
    CHECK(bigint_divmod(&q, &q, &a, &b) == BIGINT_ERR_ARG);
    bigint_set_zero(&b);
    CHECK(bigint_shift_left(&b, &b, SIZE_MAX) == BIGINT_OK);
    CHECK(b.size == 0);
    CHECK(bigint_divmod(&q, &r, &a, &b) == BIGINT_ERR_DIV0);
    expect_hex(&q, "ffffffff00000000");
    expect_hex(&r, "5");
    CHECK(bigint_from_hex(&b, "100000001") == BIGINT_OK);
    CHECK(bigint_divmod(&b, &a, &a, &b) == BIGINT_OK);
    expect_hex(&b, "ffffffff00000000");
    expect_hex(&a, "5");
    CHECK(bigint_divmod(&q, &r, &a, &b) == BIGINT_OK);
    expect_hex(&q, "0");
    expect_hex(&r, "5");

    bigint_free(&a);
    bigint_free(&b);
    bigint_free(&q);
    bigint_free(&r);
}

int main(void)
{
    test_parse();
    test_cmp();
    test_add_sub();
    test_mul();
    test_shift();
    test_bit_len();
    test_test_bit();
    test_divmod();

    if (failures)
    {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    printf("all bigint tests passed\n");
    return 0;
}
