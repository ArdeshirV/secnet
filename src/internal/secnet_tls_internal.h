#ifndef SECNET_TLS_INTERNAL_H
#define SECNET_TLS_INTERNAL_H

#include "internal/secnet_internal.h"

secnet_status_t secnet_tls_conn_attach(secnet_connection_t *conn,
                                       secnet_tls_context_t *tls_ctx,
                                       const char *server_name);
void secnet_tls_conn_free(secnet_connection_t *conn);
secnet_status_t secnet_tls_handshake_step(secnet_connection_t *conn);
secnet_status_t secnet_tls_write(secnet_connection_t *conn, const void *data,
                                 size_t len, size_t *out_written);
secnet_status_t secnet_tls_read(secnet_connection_t *conn, void *buf, size_t cap,
                                size_t *out_read);
secnet_status_t secnet_tls_shutdown_step(secnet_connection_t *conn, int *done);
int secnet_tls_is_established(const secnet_connection_t *conn);
int secnet_tls_needs_read(secnet_connection_t *conn);
int secnet_tls_wants_write(secnet_connection_t *conn);
secnet_status_t secnet_tls_peer_fingerprint(const secnet_connection_t *conn,
                                            char *out_hex, size_t out_cap);

#endif
