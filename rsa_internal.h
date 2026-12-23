#ifndef CRYPT_RSA_INTERNAL_H
#define CRYPT_RSA_INTERNAL_H

#include "rsa.h"
#include "sha256.h"

rsa_status rsa_random(void *buffer, size_t size);
rsa_status rsa_public_operation(const rsa_key *key, const uint8_t input[RSA_BYTES],
                                uint8_t output[RSA_BYTES]);
rsa_status rsa_private_operation(const rsa_key *key, const uint8_t input[RSA_BYTES],
                                 uint8_t output[RSA_BYTES]);
int rsa_key_allows(const rsa_key *key, rsa_usage usage, int require_private);

static inline uint32_t rsa_nonzero(uint32_t x)
{
    return (x | (0u - x)) >> 31;
}

static inline uint32_t rsa_mask(uint32_t bit)
{
    uint32_t mask = 0u - bit;
    __asm__("" : "+r"(mask));
    return mask;
}

#endif
