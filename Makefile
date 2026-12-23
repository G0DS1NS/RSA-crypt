.DEFAULT_GOAL := all
CC ?= cc
CFLAGS := -std=c11 -Wall -Wextra -Werror -pedantic -g
SAN := -fsanitize=address,undefined -fno-omit-frame-pointer

test: test_bigint test_rsa
	./test_bigint
	./test_rsa

test_bigint: test_bigint.c bigint.c bigint.h
	$(CC) $(CFLAGS) $(SAN) -o $@ test_bigint.c bigint.c

clean:
	rm -f test_bigint test_rsa librsa.a $(RSA_OBJ)

.PHONY: test clean

RSA_SRC := rsa.c rsa_math.c sha256.c
RSA_HDR := rsa.h rsa_internal.h sha256.h
RSA_OBJ := $(RSA_SRC:.c=.o)
OPT ?= -O2

all: librsa.a

librsa.a: $(RSA_OBJ)
	$(AR) rcs $@ $^

$(RSA_OBJ): %.o: %.c $(RSA_HDR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(OPT) -c -o $@ $<

test_rsa: test_rsa.c $(RSA_SRC) $(RSA_HDR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(OPT) $(SAN) -o $@ test_rsa.c $(RSA_SRC)

.PHONY: all

interop:
	CC="$(CC)" python3 test_interop.py

.PHONY: interop
