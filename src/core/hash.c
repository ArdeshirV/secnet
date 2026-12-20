#include "internal/secnet_hash.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <stdlib.h>
#include <stdio.h>

secnet_status_t secnet_sha256_init(secnet_sha256_t *h) {
    EVP_MD_CTX *ctx;

    if (h == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    h->ctx = NULL;
    ctx = EVP_MD_CTX_new();
    if (ctx == NULL) {
        return SECNET_ERR_NOMEM;
    }
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1) {
        EVP_MD_CTX_free(ctx);
        return SECNET_ERR_INTERNAL;
    }
    h->ctx = ctx;
    return SECNET_OK;
}

void secnet_sha256_update(secnet_sha256_t *h, const void *data, size_t len) {
    if (h == NULL || h->ctx == NULL || len == 0) {
        return;
    }
    (void)EVP_DigestUpdate((EVP_MD_CTX *)h->ctx, data, len);
}

secnet_status_t secnet_sha256_final_hex(secnet_sha256_t *h, char out[65]) {
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int md_len = 0;
    size_t i;

    if (h == NULL || h->ctx == NULL || out == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (EVP_DigestFinal_ex((EVP_MD_CTX *)h->ctx, md, &md_len) != 1 || md_len != 32) {
        secnet_sha256_free(h);
        return SECNET_ERR_INTERNAL;
    }
    for (i = 0; i < md_len; i++) {
        snprintf(out + i * 2, 3, "%02x", md[i]);
    }
    out[64] = '\0';
    secnet_sha256_free(h);
    return SECNET_OK;
}

void secnet_sha256_free(secnet_sha256_t *h) {
    if (h == NULL) {
        return;
    }
    if (h->ctx != NULL) {
        EVP_MD_CTX_free((EVP_MD_CTX *)h->ctx);
        h->ctx = NULL;
    }
}

secnet_status_t secnet_hmac_sha256(const void *key, size_t key_len,
                                   const void *data, size_t data_len,
                                   uint8_t out[32]) {
    unsigned int out_len = 0;
    if (key == NULL || data == NULL || out == NULL || out_len > 32) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (HMAC(EVP_sha256(), key, (int)key_len, (const unsigned char *)data,
             data_len, out, &out_len) == NULL || out_len != 32) {
        return SECNET_ERR_INTERNAL;
    }
    return SECNET_OK;
}
