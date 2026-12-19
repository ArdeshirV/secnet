#include "internal/secnet_tls_internal.h"

#ifdef SECNET_WITH_TLS

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#ifdef _WIN32
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SECNET_TLS_MAGIC 0x53434E53u

struct secnet_tls_context {
    uint32_t magic;
    SSL_CTX *ssl_ctx;
    secnet_tls_mode_t mode;
    char pinned_fingerprint[65];
};

struct secnet_tls_conn {
    SSL *ssl;
    int established;
    int want_write;
    uint64_t shutdown_deadline;
    char peer_fingerprint[65];
    char pinned_fingerprint[65];
};

static int hex_is_valid(const char *hex) {
    size_t i;
    if (hex == NULL || strlen(hex) != 64) {
        return 0;
    }
    for (i = 0; i < 64; i++) {
        char c = hex[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return 0;
        }
    }
    return 1;
}

static void cert_fingerprint_hex(X509 *cert, char out[65]) {
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int md_len = 0;
    size_t i;

    out[0] = '\0';
    if (cert == NULL) {
        return;
    }
    if (X509_digest(cert, EVP_sha256(), md, &md_len) != 1 || md_len != 32) {
        return;
    }
    for (i = 0; i < md_len; i++) {
        snprintf(out + i * 2, 3, "%02x", md[i]);
    }
    out[64] = '\0';
}

static secnet_status_t map_ssl_error(SSL *ssl, int ret, int *want_write) {
    int err = SSL_get_error(ssl, ret);
    if (want_write != NULL) {
        *want_write = 0;
    }
    switch (err) {
    case SSL_ERROR_NONE:
        return SECNET_OK;
    case SSL_ERROR_WANT_READ:
        return SECNET_ERR_AGAIN;
    case SSL_ERROR_WANT_WRITE:
        if (want_write != NULL) {
            *want_write = 1;
        }
        return SECNET_ERR_AGAIN;
    case SSL_ERROR_ZERO_RETURN:
        return SECNET_ERR_IO;
    case SSL_ERROR_SSL:
        if (SSL_get_verify_result(ssl) != X509_V_OK) {
            return SECNET_ERR_AUTH;
        }
        ERR_clear_error();
        return SECNET_ERR_IO;
    case SSL_ERROR_SYSCALL:
        ERR_clear_error();
        return SECNET_ERR_IO;
    default:
        return SECNET_ERR_IO;
    }
}

static int is_ip_literal(const char *host) {
    unsigned char buf[16];
    return inet_pton(AF_INET, host, buf) == 1 || inet_pton(AF_INET6, host, buf) == 1;
}

void secnet_tls_config_init(secnet_tls_config_t *config) {
    if (config == NULL) {
        return;
    }
    memset(config, 0, sizeof(*config));
    config->struct_size = sizeof(*config);
    config->abi_version = SECNET_ABI_VERSION;
    config->handshake_timeout_ms = 10000;
    config->shutdown_timeout_ms = 5000;
}

secnet_status_t secnet_tls_context_create(const secnet_tls_config_t *config,
                                          secnet_tls_context_t **out_ctx) {
    secnet_tls_context_t *t;
    SSL_CTX *ctx;
    secnet_status_t st = SECNET_OK;

    if (config == NULL || out_ctx == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (config->struct_size != sizeof(*config) ||
        config->abi_version != SECNET_ABI_VERSION) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (config->mode != SECNET_TLS_CLIENT && config->mode != SECNET_TLS_SERVER) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (config->mode == SECNET_TLS_SERVER &&
        (config->cert_file == NULL || config->key_file == NULL)) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (config->require_client_cert &&
        config->mode != SECNET_TLS_SERVER) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (config->pinned_fingerprint != NULL &&
        !hex_is_valid(config->pinned_fingerprint)) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }

    ctx = SSL_CTX_new(config->mode == SECNET_TLS_CLIENT
                          ? TLS_client_method()
                          : TLS_server_method());
    if (ctx == NULL) {
        return SECNET_ERR_INTERNAL;
    }
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1) {
        st = SECNET_ERR_UNSUPPORTED;
        goto fail;
    }
    if (config->mode == SECNET_TLS_CLIENT) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        if (config->ca_file != NULL || config->ca_path != NULL) {
            if (SSL_CTX_load_verify_locations(ctx, config->ca_file, config->ca_path) != 1) {
                st = SECNET_ERR_NOT_FOUND;
                goto fail;
            }
        } else if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
            st = SECNET_ERR_INTERNAL;
            goto fail;
        }
        if ((config->cert_file != NULL) != (config->key_file != NULL)) {
            st = SECNET_ERR_INVALID_ARGUMENT;
            goto fail;
        }
        if (config->cert_file != NULL) {
            if (SSL_CTX_use_certificate_chain_file(ctx, config->cert_file) != 1 ||
                SSL_CTX_use_PrivateKey_file(ctx, config->key_file, SSL_FILETYPE_PEM) != 1 ||
                SSL_CTX_check_private_key(ctx) != 1) {
                st = SECNET_ERR_AUTH;
                goto fail;
            }
        }
    } else {
        if (config->require_client_cert) {
            if (config->ca_file == NULL && config->ca_path == NULL) {
                st = SECNET_ERR_INVALID_ARGUMENT;
                goto fail;
            }
            if (SSL_CTX_load_verify_locations(ctx, config->ca_file, config->ca_path) != 1) {
                st = SECNET_ERR_NOT_FOUND;
                goto fail;
            }
            SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        } else {
            SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
        }
        if (SSL_CTX_use_certificate_chain_file(ctx, config->cert_file) != 1) {
            st = SECNET_ERR_AUTH;
            goto fail;
        }
        if (SSL_CTX_use_PrivateKey_file(ctx, config->key_file, SSL_FILETYPE_PEM) != 1) {
            st = SECNET_ERR_AUTH;
            goto fail;
        }
        if (SSL_CTX_check_private_key(ctx) != 1) {
            st = SECNET_ERR_AUTH;
            goto fail;
        }
    }

    t = (secnet_tls_context_t *)calloc(1, sizeof(*t));
    if (t == NULL) {
        st = SECNET_ERR_NOMEM;
        goto fail;
    }
    t->magic = SECNET_TLS_MAGIC;
    t->ssl_ctx = ctx;
    t->mode = config->mode;
    if (config->pinned_fingerprint != NULL) {
        snprintf(t->pinned_fingerprint, sizeof(t->pinned_fingerprint), "%s",
                 config->pinned_fingerprint);
    }
    *out_ctx = t;
    return SECNET_OK;

fail:
    SSL_CTX_free(ctx);
    return st;
}

void secnet_tls_context_destroy(secnet_tls_context_t *tls_ctx) {
    if (tls_ctx == NULL || tls_ctx->magic != SECNET_TLS_MAGIC) {
        return;
    }
    tls_ctx->magic = 0;
    SSL_CTX_free(tls_ctx->ssl_ctx);
    free(tls_ctx);
}

secnet_status_t secnet_tls_conn_attach(secnet_connection_t *conn,
                                       secnet_tls_context_t *tls_ctx,
                                       const char *server_name) {
    struct secnet_tls_conn *tc;
    SSL *ssl;
    BIO *bio;

    if (conn == NULL || tls_ctx == NULL || tls_ctx->magic != SECNET_TLS_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (conn->tls != NULL) {
        return SECNET_ERR_INVALID_STATE;
    }
    ssl = SSL_new(tls_ctx->ssl_ctx);
    if (ssl == NULL) {
        return SECNET_ERR_NOMEM;
    }
    bio = BIO_new_socket((int)conn->sock, BIO_NOCLOSE);
    if (bio == NULL) {
        SSL_free(ssl);
        return SECNET_ERR_NOMEM;
    }
    SSL_set_bio(ssl, bio, bio);
    if (tls_ctx->mode == SECNET_TLS_CLIENT) {
        SSL_set_connect_state(ssl);
        if (server_name == NULL || server_name[0] == '\0' ||
            memchr(server_name, '\0', 255) == NULL) {
            SSL_free(ssl);
            return SECNET_ERR_INVALID_ARGUMENT;
        }
        if (is_ip_literal(server_name)) {
            if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), server_name) != 1) {
                SSL_free(ssl);
                return SECNET_ERR_INVALID_ARGUMENT;
            }
        } else {
            if (SSL_set_tlsext_host_name(ssl, server_name) != 1 ||
                SSL_set1_host(ssl, server_name) != 1) {
                SSL_free(ssl);
                return SECNET_ERR_INVALID_ARGUMENT;
            }
        }
    } else {
        SSL_set_accept_state(ssl);
    }
    tc = (struct secnet_tls_conn *)calloc(1, sizeof(*tc));
    if (tc == NULL) {
        SSL_free(ssl);
        return SECNET_ERR_NOMEM;
    }
    tc->ssl = ssl;
    if (tls_ctx->pinned_fingerprint[0] != '\0') {
        snprintf(tc->pinned_fingerprint, sizeof(tc->pinned_fingerprint), "%s",
                 tls_ctx->pinned_fingerprint);
    }
    conn->tls = tc;
    return SECNET_OK;
}

void secnet_tls_conn_free(secnet_connection_t *conn) {
    struct secnet_tls_conn *tc;
    if (conn == NULL || conn->tls == NULL) {
        return;
    }
    tc = (struct secnet_tls_conn *)conn->tls;
    if (tc->ssl != NULL) {
        SSL_free(tc->ssl);
    }
    free(tc);
    conn->tls = NULL;
}

secnet_status_t secnet_tls_peer_fingerprint(const secnet_connection_t *conn,
                                            char *out_hex, size_t out_cap) {
    const struct secnet_tls_conn *tc;
    if (conn == NULL || conn->tls == NULL || out_hex == NULL || out_cap == 0) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    tc = (const struct secnet_tls_conn *)conn->tls;
    if (tc->peer_fingerprint[0] == '\0') {
        return SECNET_ERR_INVALID_STATE;
    }
    if (strlen(tc->peer_fingerprint) + 1 > out_cap) {
        return SECNET_ERR_LIMIT;
    }
    snprintf(out_hex, out_cap, "%s", tc->peer_fingerprint);
    return SECNET_OK;
}

int secnet_tls_is_established(const secnet_connection_t *conn) {
    const struct secnet_tls_conn *tc;
    if (conn == NULL || conn->tls == NULL) {
        return 0;
    }
    tc = (const struct secnet_tls_conn *)conn->tls;
    return tc->established;
}

int secnet_tls_needs_read(secnet_connection_t *conn) {
    struct secnet_tls_conn *tc;
    if (conn == NULL || conn->tls == NULL) {
        return 0;
    }
    tc = (struct secnet_tls_conn *)conn->tls;
    return !tc->want_write;
}

int secnet_tls_wants_write(secnet_connection_t *conn) {
    struct secnet_tls_conn *tc;
    if (conn == NULL || conn->tls == NULL) {
        return 0;
    }
    tc = (struct secnet_tls_conn *)conn->tls;
    return tc->want_write;
}

secnet_status_t secnet_tls_handshake_step(secnet_connection_t *conn) {
    struct secnet_tls_conn *tc;
    int ret;

    if (conn == NULL || conn->tls == NULL) {
        return SECNET_ERR_INVALID_STATE;
    }
    tc = (struct secnet_tls_conn *)conn->tls;
    if (tc->established) {
        return SECNET_OK;
    }
    ret = SSL_do_handshake(tc->ssl);
    if (ret == 1) {
        X509 *peer = SSL_get1_peer_certificate(tc->ssl);
        cert_fingerprint_hex(peer, tc->peer_fingerprint);
        X509_free(peer);
        if (tc->pinned_fingerprint[0] != '\0' &&
            strcmp(tc->peer_fingerprint, tc->pinned_fingerprint) != 0) {
            return SECNET_ERR_AUTH;
        }
        tc->established = 1;
        tc->want_write = 0;
        return SECNET_OK;
    }
    return map_ssl_error(tc->ssl, ret, &tc->want_write);
}

secnet_status_t secnet_tls_write(secnet_connection_t *conn, const void *data,
                                 size_t len, size_t *out_written) {
    struct secnet_tls_conn *tc;
    int ret;
    size_t chunk;

    if (conn == NULL || conn->tls == NULL || data == NULL || out_written == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (!secnet_tls_is_established(conn)) {
        return SECNET_ERR_INVALID_STATE;
    }
    tc = (struct secnet_tls_conn *)conn->tls;
    chunk = len > 0x40000000u ? 0x40000000u : len;
    ret = SSL_write(tc->ssl, data, (int)chunk);
    if (ret > 0) {
        *out_written = (size_t)ret;
        return SECNET_OK;
    }
    *out_written = 0;
    return map_ssl_error(tc->ssl, ret, &tc->want_write);
}

secnet_status_t secnet_tls_read(secnet_connection_t *conn, void *buf, size_t cap,
                                size_t *out_read) {
    struct secnet_tls_conn *tc;
    int ret;
    size_t chunk;

    if (conn == NULL || conn->tls == NULL || buf == NULL ||
        out_read == NULL || cap == 0) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (!secnet_tls_is_established(conn)) {
        return SECNET_ERR_INVALID_STATE;
    }
    tc = (struct secnet_tls_conn *)conn->tls;
    chunk = cap > 0x40000000u ? 0x40000000u : cap;
    ret = SSL_read(tc->ssl, buf, (int)chunk);
    if (ret > 0) {
        *out_read = (size_t)ret;
        return SECNET_OK;
    }
    *out_read = 0;
    return map_ssl_error(tc->ssl, ret, &tc->want_write);
}

secnet_status_t secnet_tls_shutdown_step(secnet_connection_t *conn, int *done) {
    struct secnet_tls_conn *tc;
    int ret;

    if (conn == NULL || conn->tls == NULL || done == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    *done = 0;
    tc = (struct secnet_tls_conn *)conn->tls;
    if (!tc->established) {
        *done = 1;
        return SECNET_OK;
    }
    ret = SSL_shutdown(tc->ssl);
    if (ret == 1) {
        *done = 1;
        return SECNET_OK;
    }
    if (ret == 0) {
        /* close_notify sent; peer close_notify not yet received */
        return SECNET_ERR_AGAIN;
    }
    {
        secnet_status_t st = map_ssl_error(tc->ssl, ret, &tc->want_write);
        if (st == SECNET_ERR_AGAIN) {
            return st;
        }
        /* peer gone or protocol error during shutdown: complete shutdown */
        *done = 1;
        return SECNET_OK;
    }
}

#else

#include <string.h>

static struct secnet_tls_context *g_unused;

secnet_status_t secnet_tls_conn_attach(secnet_connection_t *conn,
                                       secnet_tls_context_t *tls_ctx,
                                       const char *server_name) {
    (void)conn; (void)tls_ctx; (void)server_name;
    return SECNET_ERR_UNSUPPORTED;
}
void secnet_tls_conn_free(secnet_connection_t *conn) { (void)conn; }
secnet_status_t secnet_tls_handshake_step(secnet_connection_t *conn) {
    (void)conn; return SECNET_ERR_UNSUPPORTED;
}
secnet_status_t secnet_tls_write(secnet_connection_t *conn, const void *data,
                                 size_t len, size_t *out_written) {
    (void)conn; (void)data; (void)len; (void)out_written;
    return SECNET_ERR_UNSUPPORTED;
}
secnet_status_t secnet_tls_read(secnet_connection_t *conn, void *buf, size_t cap,
                                size_t *out_read) {
    (void)conn; (void)buf; (void)cap; (void)out_read;
    return SECNET_ERR_UNSUPPORTED;
}
secnet_status_t secnet_tls_shutdown_step(secnet_connection_t *conn, int *done) {
    (void)conn; (void)done; return SECNET_ERR_UNSUPPORTED;
}
int secnet_tls_is_established(const secnet_connection_t *conn) { (void)conn; return 0; }
secnet_status_t secnet_tls_peer_fingerprint(const secnet_connection_t *conn,
                                            char *out_hex, size_t out_cap) {
    (void)conn; (void)out_hex; (void)out_cap;
    return SECNET_ERR_UNSUPPORTED;
}
int secnet_tls_needs_read(secnet_connection_t *conn) { (void)conn; return 0; }
int secnet_tls_wants_write(secnet_connection_t *conn) { (void)conn; return 0; }
void secnet_tls_config_init(secnet_tls_config_t *config) {
    if (config == NULL) return;
    memset(config, 0, sizeof(*config));
    config->struct_size = sizeof(*config);
    config->abi_version = SECNET_ABI_VERSION;
    config->handshake_timeout_ms = 10000;
    config->shutdown_timeout_ms = 5000;
}
secnet_status_t secnet_tls_context_create(const secnet_tls_config_t *config,
                                          secnet_tls_context_t **out_ctx) {
    (void)config; (void)out_ctx; (void)g_unused;
    return SECNET_ERR_UNSUPPORTED;
}
void secnet_tls_context_destroy(secnet_tls_context_t *tls_ctx) { (void)tls_ctx; }
#endif
