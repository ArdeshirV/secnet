#ifndef SECNET_HASH_H
#define SECNET_HASH_H

#include <stddef.h>
#include <stdint.h>

#include "secnet/secnet.h"

typedef struct secnet_sha256 {
    void *ctx;
} secnet_sha256_t;

secnet_status_t secnet_sha256_init(secnet_sha256_t *h);
void secnet_sha256_update(secnet_sha256_t *h, const void *data, size_t len);
secnet_status_t secnet_sha256_final_hex(secnet_sha256_t *h, char out[65]);
void secnet_sha256_free(secnet_sha256_t *h);
secnet_status_t secnet_hmac_sha256(const void *key, size_t key_len,
                                   const void *data, size_t data_len,
                                   uint8_t out[32]);

#endif
