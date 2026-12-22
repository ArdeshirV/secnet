#include "internal/secnet_internal.h"
#include "internal/secnet_tls_internal.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>

void secnet_peer_register(secnet_context_t *ctx, secnet_peer_t *peer) {
    peer->prev = NULL;
    peer->next = ctx->peers;
    if (ctx->peers != NULL) {
        ctx->peers->prev = peer;
    }
    ctx->peers = peer;
}

void secnet_peer_unregister(secnet_peer_t *peer) {
    secnet_context_t *ctx = peer->ctx;
    if (ctx == NULL) {
        return;
    }
    if (peer->prev != NULL) {
        peer->prev->next = peer->next;
    } else {
        ctx->peers = peer->next;
    }
    if (peer->next != NULL) {
        peer->next->prev = peer->prev;
    }
    peer->prev = NULL;
    peer->next = NULL;
}

void secnet_session_register(secnet_context_t *ctx, secnet_session_t *session) {
    session->prev = NULL;
    session->next = ctx->sessions;
    if (ctx->sessions != NULL) {
        ctx->sessions->prev = session;
    }
    ctx->sessions = session;
}

void secnet_session_unregister(secnet_session_t *session) {
    secnet_context_t *ctx = session->ctx;
    if (ctx == NULL) {
        return;
    }
    if (session->prev != NULL) {
        session->prev->next = session->next;
    } else {
        ctx->sessions = session->next;
    }
    if (session->next != NULL) {
        session->next->prev = session->prev;
    }
    session->prev = NULL;
    session->next = NULL;
}

int secnet_session_is_busy(const secnet_session_t *session) {
    if (session == NULL || session->ctx == NULL) {
        return 0;
    }
    for (const secnet_transfer_t *t = session->ctx->transfers; t != NULL; t = t->next) {
        if (t->session == session && t->state != SECNET_XFER_COMPLETED &&
            t->state != SECNET_XFER_FAILED && t->state != SECNET_XFER_CANCELLED) {
            return 1;
        }
    }
    for (const secnet_file_transfer_t *f = session->ctx->file_transfers; f != NULL; f = f->next) {
        if (f->session == session && !f->completed && !f->failed && !f->cancelled) {
            return 1;
        }
    }
    return 0;
}

void secnet_transfer_register(secnet_context_t *ctx, secnet_transfer_t *transfer) {
    transfer->prev = NULL;
    transfer->next = ctx->transfers;
    if (ctx->transfers != NULL) {
        ctx->transfers->prev = transfer;
    }
    ctx->transfers = transfer;
}

void secnet_transfer_unregister(secnet_transfer_t *transfer) {
    secnet_context_t *ctx = transfer->ctx;
    if (ctx == NULL) {
        return;
    }
    if (transfer->prev != NULL) {
        transfer->prev->next = transfer->next;
    } else {
        ctx->transfers = transfer->next;
    }
    if (transfer->next != NULL) {
        transfer->next->prev = transfer->prev;
    }
    transfer->prev = NULL;
    transfer->next = NULL;
}

char *gen_peer_id(void) {
    static unsigned counter = 0;
    static char buf[SECNET_PEER_ID_MAX];
    snprintf(buf, sizeof(buf), "peer-%u-%u", (unsigned)secnet_now_ms(), counter++);
    return buf;
}

void secnet_file_register(secnet_context_t *ctx, secnet_file_transfer_t *ft) {
    ft->prev = NULL;
    ft->next = ctx->file_transfers;
    if (ctx->file_transfers != NULL) {
        ctx->file_transfers->prev = ft;
    }
    ctx->file_transfers = ft;
}

void secnet_file_unregister(secnet_file_transfer_t *ft) {
    secnet_context_t *ctx = ft->ctx;
    if (ctx == NULL) {
        return;
    }
    if (ft->prev != NULL) {
        ft->prev->next = ft->next;
    } else {
        ctx->file_transfers = ft->next;
    }
    if (ft->next != NULL) {
        ft->next->prev = ft->prev;
    }
    ft->prev = NULL;
    ft->next = NULL;
}

char *gen_transfer_id(void) {
    static unsigned counter = 0;
    static char buf[SECNET_XFER_ID_MAX];
    snprintf(buf, sizeof(buf), "xfer-%u-%u", (unsigned)secnet_now_ms(), counter++);
    return buf;
}

secnet_status_t secnet_peer_create(secnet_context_t *ctx,
                                   const secnet_endpoint_t *endpoint,
                                   secnet_peer_t **out_peer) {
    secnet_peer_t *peer;

    if (ctx == NULL || ctx->magic != SECNET_CONTEXT_MAGIC ||
        endpoint == NULL || out_peer == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (ctx->state != SECNET_STATE_RUNNING) {
        return SECNET_ERR_INVALID_STATE;
    }
    peer = (secnet_peer_t *)calloc(1, sizeof(*peer));
    if (peer == NULL) {
        return SECNET_ERR_NOMEM;
    }
    peer->magic = SECNET_PEER_MAGIC;
    peer->ctx = ctx;
    snprintf(peer->peer_id, sizeof(peer->peer_id), "%s", gen_peer_id());
    peer->endpoint = *endpoint;
    peer->state = SECNET_PEER_DISCONNECTED;
    peer->authenticated = 0;
    secnet_peer_register(ctx, peer);
    *out_peer = peer;
    return SECNET_OK;
}

secnet_status_t secnet_peer_destroy(secnet_peer_t *peer) {
    secnet_session_t *s;

    if (peer == NULL || peer->magic != SECNET_PEER_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    s = peer->ctx != NULL ? peer->ctx->sessions : NULL;
    while (s != NULL) {
        if (s->peer == peer &&
            (s->state == SECNET_SESSION_ESTABLISHING ||
             s->state == SECNET_SESSION_CLOSING)) {
            return SECNET_ERR_INVALID_STATE;
        }
        if (s->peer == peer && peer->ctx != NULL) {
            secnet_transfer_t *t;
            secnet_file_transfer_t *f;
            for (t = peer->ctx->transfers; t != NULL; t = t->next) {
                if (t->session == s) {
                    return SECNET_ERR_INVALID_STATE;
                }
            }
            for (f = peer->ctx->file_transfers; f != NULL; f = f->next) {
                if (f->session == s) {
                    return SECNET_ERR_INVALID_STATE;
                }
            }
        }
        s = s->next;
    }
    s = peer->ctx != NULL ? peer->ctx->sessions : NULL;
    while (s != NULL) {
        secnet_session_t *next = s->next;
        if (s->peer == peer) {
            s->establish_cb = NULL;
            s->establish_user_data = NULL;
            s->close_cb = NULL;
            s->close_user_data = NULL;
            s->peer = NULL;
            s->state = SECNET_SESSION_CLOSED;
            secnet_session_unregister(s);
            s->magic = 0;
            free(s);
        }
        s = next;
    }
    peer->conn = NULL;
    secnet_peer_unregister(peer);
    peer->magic = 0;
    free(peer);
    return SECNET_OK;
}

secnet_status_t secnet_peer_get_info(const secnet_peer_t *peer,
                                     secnet_peer_info_t *out_info) {
    if (peer == NULL || peer->magic != SECNET_PEER_MAGIC ||
        out_info == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    memset(out_info, 0, sizeof(*out_info));
    snprintf(out_info->peer_id, sizeof(out_info->peer_id), "%s", peer->peer_id);
    out_info->endpoint = peer->endpoint;
    out_info->state = peer->state;
    out_info->authenticated = peer->authenticated;
    snprintf(out_info->cert_fingerprint, sizeof(out_info->cert_fingerprint), "%s",
             peer->cert_fingerprint);
    return SECNET_OK;
}

secnet_status_t secnet_peer_set_connection(secnet_peer_t *peer,
                                           secnet_connection_t *conn) {
    if (peer == NULL || peer->magic != SECNET_PEER_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (conn != NULL && conn->magic != SECNET_CONN_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (conn != NULL && conn->ctx != peer->ctx) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (peer->conn != NULL && conn != NULL &&
        peer->conn->state != SECNET_CONN_CLOSED &&
        peer->conn->state != SECNET_CONN_FAILED) {
        return SECNET_ERR_INVALID_STATE;
    }
    peer->conn = conn;
    if (conn != NULL) {
        peer->state = SECNET_PEER_CONNECTED;
    } else {
        peer->state = SECNET_PEER_DISCONNECTED;
        peer->authenticated = 0;
        peer->cert_fingerprint[0] = '\0';
    }
    return SECNET_OK;
}

secnet_status_t secnet_peer_set_tls_context(secnet_peer_t *peer,
                                            secnet_tls_context_t *tls_ctx) {
    if (peer == NULL || peer->magic != SECNET_PEER_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    peer->tls_ctx = tls_ctx;
    return SECNET_OK;
}

secnet_connection_t *secnet_peer_get_connection(const secnet_peer_t *peer) {
    if (peer == NULL || peer->magic != SECNET_PEER_MAGIC) {
        return NULL;
    }
    return peer->conn;
}

secnet_status_t secnet_session_create(secnet_context_t *ctx,
                                      secnet_peer_t *peer,
                                      secnet_session_t **out_session) {
    secnet_session_t *session;

    if (ctx == NULL || ctx->magic != SECNET_CONTEXT_MAGIC ||
        peer == NULL || peer->magic != SECNET_PEER_MAGIC ||
        out_session == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (ctx->state != SECNET_STATE_RUNNING) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (peer->ctx != ctx) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    session = (secnet_session_t *)calloc(1, sizeof(*session));
    if (session == NULL) {
        return SECNET_ERR_NOMEM;
    }
    session->magic = SECNET_SESSION_MAGIC;
    session->ctx = ctx;
    session->peer = peer;
    session->state = SECNET_SESSION_IDLE;
    secnet_session_register(ctx, session);
    *out_session = session;
    return SECNET_OK;
}

void secnet_session_destroy_internal(secnet_session_t *session) {
    if (session == NULL || session->magic != SECNET_SESSION_MAGIC) {
        return;
    }
    session->establish_cb = NULL;
    session->establish_user_data = NULL;
    session->close_cb = NULL;
    session->close_user_data = NULL;
    secnet_session_unregister(session);
    session->magic = 0;
    free(session);
}

secnet_status_t secnet_session_destroy(secnet_session_t *session) {
    secnet_transfer_t *t;
    secnet_file_transfer_t *f;

    if (session == NULL || session->magic != SECNET_SESSION_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (session->state == SECNET_SESSION_ESTABLISHING ||
        session->state == SECNET_SESSION_CLOSING) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (session->ctx != NULL) {
        for (t = session->ctx->transfers; t != NULL; t = t->next) {
            if (t->session == session) {
                return SECNET_ERR_INVALID_STATE;
            }
        }
        for (f = session->ctx->file_transfers; f != NULL; f = f->next) {
            if (f->session == session) {
                return SECNET_ERR_INVALID_STATE;
            }
        }
    }
    secnet_session_destroy_internal(session);
    return SECNET_OK;
}

secnet_status_t secnet_session_get_state(const secnet_session_t *session) {
    if (session == NULL || session->magic != SECNET_SESSION_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    return (secnet_status_t)session->state;
}

static void session_establish_cb(void *user_data, secnet_status_t status,
                                 size_t transferred) {
    secnet_session_t *session = (secnet_session_t *)user_data;
    secnet_io_cb cb;
    void *ud;

    (void)transferred;
    if (session == NULL || session->magic != SECNET_SESSION_MAGIC) {
        return;
    }
    if (status == SECNET_OK) {
        session->state = SECNET_SESSION_ESTABLISHED;
        if (session->peer != NULL && session->peer->magic == SECNET_PEER_MAGIC) {
            secnet_connection_t *conn = session->peer->conn;
            session->peer->cert_fingerprint[0] = '\0';
            if (conn != NULL &&
                secnet_connection_tls_peer_fingerprint(conn,
                                                       session->peer->cert_fingerprint,
                                                       sizeof(session->peer->cert_fingerprint)) == SECNET_OK &&
                session->peer->cert_fingerprint[0] != '\0') {
                session->peer->authenticated = 1;
                session->peer->state = SECNET_PEER_AUTHENTICATED;
            } else {
                session->peer->authenticated = 0;
            }
        }
    } else {
        session->state = SECNET_SESSION_CLOSED;
        if (session->peer != NULL && session->peer->magic == SECNET_PEER_MAGIC) {
            session->peer->authenticated = 0;
        }
    }
    cb = session->establish_cb;
    ud = session->establish_user_data;
    session->establish_cb = NULL;
    session->establish_user_data = NULL;
    if (cb != NULL) {
        cb(ud, status, 0);
    }
}

secnet_status_t secnet_session_establish(secnet_session_t *session,
                                         uint32_t timeout_ms,
                                         secnet_io_cb callback,
                                         void *user_data,
                                         secnet_operation_t **out_op) {
    secnet_connection_t *conn;
    secnet_tls_context_t *tls_ctx;
    secnet_operation_t *op;
    secnet_status_t st;

    if (session == NULL || session->magic != SECNET_SESSION_MAGIC ||
        callback == NULL || out_op == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (session->state != SECNET_SESSION_IDLE) {
        return SECNET_ERR_INVALID_STATE;
    }
    conn = session->peer->conn;
    if (conn == NULL) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (conn->tls != NULL || conn->ops_head != NULL) {
        return SECNET_ERR_INVALID_STATE;
    }
    tls_ctx = session->peer->tls_ctx;
    if (tls_ctx == NULL) {
        return SECNET_ERR_INVALID_STATE;
    }
    st = secnet_tls_conn_attach(conn, tls_ctx, session->peer->endpoint.host);
    if (st != SECNET_OK) {
        return st;
    }
    op = (secnet_operation_t *)calloc(1, sizeof(*op));
    if (op == NULL) {
        secnet_tls_conn_free(conn);
        return SECNET_ERR_NOMEM;
    }
    session->establish_cb = callback;
    session->establish_user_data = user_data;
    op->conn = conn;
    op->kind = SECNET_OP_TLS_HANDSHAKE;
    op->deadline_ms = timeout_ms == 0 ? 0 : secnet_now_ms() + timeout_ms;
    op->cb = session_establish_cb;
    op->user_data = session;
    op->state = 0;
    conn->ops_head = op;
    conn->ops_tail = op;
    *out_op = op;
    session->state = SECNET_SESSION_ESTABLISHING;
    return SECNET_OK;
}

static void session_close_cb(void *user_data, secnet_status_t status,
                             size_t transferred) {
    secnet_session_t *session = (secnet_session_t *)user_data;
    secnet_io_cb cb;
    void *ud;

    (void)transferred;
    if (session == NULL || session->magic != SECNET_SESSION_MAGIC) {
        return;
    }
    session->state = SECNET_SESSION_CLOSED;
    cb = session->close_cb;
    ud = session->close_user_data;
    session->close_cb = NULL;
    session->close_user_data = NULL;
    if (cb != NULL) {
        cb(ud, status, 0);
    }
}

secnet_status_t secnet_session_close(secnet_session_t *session,
                                     uint32_t timeout_ms,
                                     secnet_io_cb callback,
                                     void *user_data,
                                     secnet_operation_t **out_op) {
    secnet_connection_t *conn;
    secnet_operation_t *op;

    if (session == NULL || session->magic != SECNET_SESSION_MAGIC ||
        callback == NULL || out_op == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (session->state != SECNET_SESSION_ESTABLISHED) {
        return SECNET_ERR_INVALID_STATE;
    }
    conn = session->peer->conn;
    if (conn == NULL || conn->tls == NULL) {
        return SECNET_ERR_INVALID_STATE;
    }
    /* Do not overwrite a pending connection operation (it would leak and its
     * callback would never fire). */
    if (conn->ops_head != NULL) {
        return SECNET_ERR_INVALID_STATE;
    }
    op = (secnet_operation_t *)calloc(1, sizeof(*op));
    if (op == NULL) {
        return SECNET_ERR_NOMEM;
    }
    session->close_cb = callback;
    session->close_user_data = user_data;
    op->conn = conn;
    op->kind = SECNET_OP_TLS_SHUTDOWN;
    op->deadline_ms = timeout_ms == 0 ? 0 : secnet_now_ms() + timeout_ms;
    op->cb = session_close_cb;
    op->user_data = session;
    op->state = 0;
    conn->ops_head = op;
    conn->ops_tail = op;
    *out_op = op;
    session->state = SECNET_SESSION_CLOSING;
    return SECNET_OK;
}

secnet_peer_t *secnet_session_get_peer(const secnet_session_t *session) {
    if (session == NULL || session->magic != SECNET_SESSION_MAGIC) {
        return NULL;
    }
    return session->peer;
}
