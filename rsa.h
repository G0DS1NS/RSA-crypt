#ifndef CRYPT_RSA_H
#define CRYPT_RSA_H

#include <stddef.h>
#include <stdint.h>

#define RSA_BYTES 384u
#define RSA_FACTOR_BYTES (RSA_BYTES / 2)
#define RSA_OAEP_MAX (RSA_BYTES - 66u)

typedef enum { RSA_ENCRYPTION = 1, RSA_SIGNATURE = 2 } rsa_usage;
typedef enum {
    RSA_OK = 0,
    RSA_INVALID_ARGUMENT,
    RSA_INVALID_KEY,
    RSA_RANDOM_FAILURE,
    RSA_NO_MEMORY,
    RSA_REJECTED
} rsa_status;
typedef struct rsa_key rsa_key;

rsa_status rsa_generate(rsa_key **out, rsa_usage usage);
rsa_status rsa_import_public(rsa_key **out, rsa_usage usage,
                             const uint8_t modulus[RSA_BYTES]);
rsa_status rsa_import_private(rsa_key **out, rsa_usage usage,
                              const uint8_t p[RSA_FACTOR_BYTES],
                              const uint8_t q[RSA_FACTOR_BYTES]);
rsa_status rsa_export_public(const rsa_key *key, uint8_t modulus[RSA_BYTES]);

rsa_status rsa_export_private(const rsa_key *key, uint8_t p[RSA_FACTOR_BYTES],
                              uint8_t q[RSA_FACTOR_BYTES]);
void rsa_free(rsa_key *key);

rsa_status rsa_encrypt(const rsa_key *key, const void *message, size_t message_size,
                       uint8_t ciphertext[RSA_BYTES]);
rsa_status rsa_decrypt(const rsa_key *key, const uint8_t *ciphertext,
                       size_t ciphertext_size, uint8_t message[RSA_OAEP_MAX],
                       size_t *message_size);

rsa_status rsa_sign(const rsa_key *key, const void *message, size_t message_size,
                    uint8_t signature[RSA_BYTES]);
rsa_status rsa_verify(const rsa_key *key, const void *message, size_t message_size,
                      const uint8_t *signature, size_t signature_size);

#endif
