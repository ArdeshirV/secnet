#include "internal/secnet_internal.h"
#include "internal/secnet_frame.h"

#include <stdlib.h>
#include <string.h>

static int endpoint_valid(const secnet_endpoint_t *endpoint) {
    return memchr(endpoint->host, '\0', SECNET_HOST_MAX) != NULL;
}

void secnet_conn_register(secnet_context_t *ctx, secnet_connection_t *conn) {
    conn->prev = NULL;
    conn->next = ctx->conns;
    if (ctx->conns != NULL) {
        ctx->conns->prev = conn;
    }
    ctx->conns = conn;
    conn->registry_index = ctx->conn_count;
    ctx->conn_count++;
}

void secnet_conn_unregister(secnet_connection_t *conn) {
    secnet_context_t *ctx = conn->ctx;
    if (ctx == NULL) {
        return;
    }
    if (conn->prev != NULL) {
        conn->prev->next = conn->next;
    } else {
        ctx->conns = conn->next;
    }
    if (conn->next != NULL) {
        conn->next->prev = conn->prev;
    }
    conn->prev = NULL;
    conn->next = NULL;
    if (ctx->conn_count > 0) {
        ctx->conn_count--;
    }
}

void secnet_listener_register(secnet_context_t *ctx, secnet_listener_t *l) {
    l->prev = NULL;
    l->next = ctx->listeners;
    if (ctx->listeners != NULL) {
        ctx->listeners->prev = l;
    }
    ctx->listeners = l;
}

void secnet_listener_unregister(secnet_listener_t *l) {
    secnet_context_t *ctx = l->ctx;
    if (ctx == NULL) {
        return;
    }
    if (l->prev != NULL) {
        l->prev->next = l->next;
    } else {
        ctx->listeners = l->next;
    }
    if (l->next != NULL) {
        l->next->prev = l->prev;
    }
    l->prev = NULL;
    l->next = NULL;
}

static void flush_ops(secnet_connection_t *conn, secnet_status_t terminal, int notify);

void secnet_conn_destroy_internal(secnet_connection_t *conn) {
    if (conn == NULL) {
        return;
    }
    flush_ops(conn, SECNET_ERR_CANCELLED, 0);
    secnet_conn_unregister(conn);
    if (conn->sock != SECNET_INVALID_SOCKET) {
        secnet_sock_close(conn->sock);
    }
    conn->sock = SECNET_INVALID_SOCKET;
    conn->magic = 0;
    free(conn);
}

secnet_status_t secnet_listen(secnet_context_t *ctx,
                              const secnet_endpoint_t *endpoint,
                              uint32_t backlog,
                              secnet_listener_t **out_listener) {
    secnet_listener_t *l;
    secnet_socket_t sock = SECNET_INVALID_SOCKET;
    secnet_status_t st;

    if (ctx == NULL || ctx->magic != SECNET_CONTEXT_MAGIC ||
        endpoint == NULL || out_listener == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (ctx->state != SECNET_STATE_RUNNING) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (!endpoint_valid(endpoint)) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    st = secnet_sock_listen(endpoint->host, endpoint->port, backlog, &sock);
    if (st != SECNET_OK) {
        return st;
    }
    l = (secnet_listener_t *)calloc(1, sizeof(*l));
    if (l == NULL) {
        secnet_sock_close(sock);
        return SECNET_ERR_NOMEM;
    }
    l->magic = SECNET_LISTENER_MAGIC;
    l->ctx = ctx;
    l->sock = sock;
    secnet_listener_register(ctx, l);
    *out_listener = l;
    return SECNET_OK;
}

secnet_status_t secnet_listener_accept(secnet_listener_t *listener,
                                       uint32_t timeout_ms,
                                       secnet_connection_t **out_conn) {
    secnet_connection_t *c;
    secnet_socket_t sock = SECNET_INVALID_SOCKET;
    secnet_status_t st;
    uint64_t deadline;

    if (listener == NULL || listener->magic != SECNET_LISTENER_MAGIC ||
        out_conn == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (listener->ctx->state != SECNET_STATE_RUNNING) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (listener->ctx->conn_count >= listener->ctx->config.max_connections) {
        return SECNET_ERR_LIMIT;
    }
    deadline = secnet_now_ms() + timeout_ms;
    for (;;) {
        uint32_t remaining;
        uint64_t now = secnet_now_ms();
        if (now >= deadline) {
            return SECNET_ERR_TIMEOUT;
        }
        remaining = (uint32_t)(deadline - now);
        st = secnet_sock_accept(listener->sock, remaining, &sock);
        if (st == SECNET_OK) {
            break;
        }
        if (st != SECNET_ERR_TIMEOUT) {
            return st;
        }
    }
    c = (secnet_connection_t *)calloc(1, sizeof(*c));
    if (c == NULL) {
        secnet_sock_close(sock);
        return SECNET_ERR_NOMEM;
    }
    c->magic = SECNET_CONN_MAGIC;
    c->ctx = listener->ctx;
    c->sock = sock;
    c->state = SECNET_CONN_OPEN;
    secnet_conn_register(c->ctx, c);
    *out_conn = c;
    return SECNET_OK;
}

void secnet_listener_close(secnet_listener_t *listener) {
    if (listener == NULL || listener->magic != SECNET_LISTENER_MAGIC) {
        return;
    }
    secnet_listener_unregister(listener);
    secnet_sock_close(listener->sock);
    listener->magic = 0;
    free(listener);
}

secnet_status_t secnet_connect(secnet_context_t *ctx,
                               const secnet_endpoint_t *endpoint,
                               uint32_t timeout_ms,
                               secnet_connection_t **out_conn) {
    secnet_connection_t *c;
    secnet_socket_t sock = SECNET_INVALID_SOCKET;
    secnet_status_t st;

    if (ctx == NULL || ctx->magic != SECNET_CONTEXT_MAGIC ||
        endpoint == NULL || out_conn == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (ctx->state != SECNET_STATE_RUNNING) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (ctx->conn_count >= ctx->config.max_connections) {
        return SECNET_ERR_LIMIT;
    }
    if (!endpoint_valid(endpoint)) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    st = secnet_sock_connect(endpoint->host, endpoint->port, timeout_ms, &sock);
    if (st != SECNET_OK) {
        return st;
    }
    c = (secnet_connection_t *)calloc(1, sizeof(*c));
    if (c == NULL) {
        secnet_sock_close(sock);
        return SECNET_ERR_NOMEM;
    }
    c->magic = SECNET_CONN_MAGIC;
    c->ctx = ctx;
    c->sock = sock;
    c->state = SECNET_CONN_OPEN;
    secnet_conn_register(ctx, c);
    *out_conn = c;
    return SECNET_OK;
}

static void flush_ops(secnet_connection_t *conn, secnet_status_t terminal, int notify) {
    secnet_operation_t *op = conn->ops_head;
    conn->ops_head = NULL;
    conn->ops_tail = NULL;
    conn->queued_bytes = 0;
    while (op != NULL) {
        secnet_operation_t *next = op->next;
        secnet_io_cb cb = op->cb;
        void *ud = op->user_data;
        op->next = NULL;
        op->state = 3;
        if (notify && cb != NULL) {
            cb(ud, terminal, 0);
        }
        free(op->data);
        free(op);
        op = next;
    }
}

secnet_status_t secnet_connection_send(secnet_connection_t *conn,
                                       const void *data, size_t len,
                                       uint32_t timeout_ms,
                                       size_t *out_sent) {
    if (conn == NULL || conn->magic != SECNET_CONN_MAGIC ||
        data == NULL || out_sent == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (conn->state != SECNET_CONN_OPEN) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (len > conn->ctx->config.max_message_size) {
        return SECNET_ERR_LIMIT;
    }
    if (len == 0) {
        *out_sent = 0;
        return SECNET_OK;
    }
    {
        secnet_status_t st = secnet_sock_send(conn->sock, data, len, timeout_ms, out_sent);
        if (st != SECNET_OK) {
            if (st == SECNET_ERR_IO) {
                conn->state = SECNET_CONN_FAILED;
            }
            return st;
        }
    }
    return SECNET_OK;
}

secnet_status_t secnet_connection_recv(secnet_connection_t *conn,
                                       void *buf, size_t cap,
                                       uint32_t timeout_ms,
                                       size_t *out_received) {
    if (conn == NULL || conn->magic != SECNET_CONN_MAGIC ||
        buf == NULL || out_received == NULL || cap == 0) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (conn->state != SECNET_CONN_OPEN) {
        return SECNET_ERR_INVALID_STATE;
    }
    {
        secnet_status_t st = secnet_sock_recv(conn->sock, buf, cap, timeout_ms, out_received);
        if (st != SECNET_OK) {
            if (st == SECNET_ERR_IO) {
                conn->state = SECNET_CONN_CLOSED;
            }
            return st;
        }
    }
    return SECNET_OK;
}

secnet_status_t secnet_connection_send_frame(secnet_connection_t *conn,
                                             uint8_t flags,
                                             const void *payload,
                                             uint32_t payload_len,
                                             uint32_t timeout_ms,
                                             size_t *out_frame_len) {
    uint8_t hdr[SECNET_FRAME_HEADER_SIZE];
    secnet_frame_header_t fh;
    size_t hdr_len = 0;
    size_t sent = 0;
    secnet_status_t st;
    uint8_t *buf;
    size_t total;

    if (conn == NULL || conn->magic != SECNET_CONN_MAGIC ||
        out_frame_len == NULL || (payload == NULL && payload_len > 0)) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (payload_len > conn->ctx->config.max_message_size) {
        return SECNET_ERR_LIMIT;
    }
    fh.version = SECNET_FRAME_VERSION_DEFAULT;
    fh.flags = flags;
    fh.payload_len = payload_len;
    st = secnet_frame_encode(&fh, hdr, sizeof(hdr), &hdr_len);
    if (st != SECNET_OK) {
        return st;
    }
    total = hdr_len + (size_t)payload_len;
    if (total > conn->ctx->config.max_message_size + SECNET_FRAME_HEADER_SIZE) {
        return SECNET_ERR_LIMIT;
    }
    buf = (uint8_t *)malloc(total);
    if (buf == NULL) {
        return SECNET_ERR_NOMEM;
    }
    memcpy(buf, hdr, hdr_len);
    if (payload_len > 0) {
        memcpy(buf + hdr_len, payload, payload_len);
    }
    st = secnet_connection_send(conn, buf, total, timeout_ms, &sent);
    free(buf);
    if (st != SECNET_OK) {
        return st;
    }
    *out_frame_len = sent;
    return SECNET_OK;
}

secnet_status_t secnet_connection_recv_frame(secnet_connection_t *conn,
                                             void *payload,
                                             uint32_t cap,
                                             uint32_t timeout_ms,
                                             secnet_frame_header_t *out_hdr,
                                             uint32_t *out_payload_len) {
    uint8_t hdr_buf[SECNET_FRAME_HEADER_SIZE];
    uint64_t deadline;
    size_t got = 0;
    size_t consumed = 0;
    secnet_status_t st;
    secnet_frame_header_t hdr;
    size_t total = 0;

    if (conn == NULL || conn->magic != SECNET_CONN_MAGIC ||
        payload == NULL || out_hdr == NULL || out_payload_len == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    deadline = secnet_now_ms() + timeout_ms;
    while (got < sizeof(hdr_buf)) {
        uint64_t now = secnet_now_ms();
        uint32_t remaining;
        size_t n = 0;
        if (now >= deadline) {
            return SECNET_ERR_TIMEOUT;
        }
        remaining = (uint32_t)(deadline - now);
        st = secnet_connection_recv(conn, hdr_buf + got, sizeof(hdr_buf) - got,
                                    remaining, &n);
        if (st != SECNET_OK) {
            return st;
        }
        got += n;
    }
    st = secnet_frame_decode(hdr_buf, sizeof(hdr_buf), &hdr, &consumed);
    if (st != SECNET_OK) {
        return st;
    }
    if (hdr.payload_len > conn->ctx->config.max_message_size) {
        return SECNET_ERR_LIMIT;
    }
    if (hdr.payload_len > cap) {
        return SECNET_ERR_LIMIT;
    }
    while (total < hdr.payload_len) {
        uint64_t now = secnet_now_ms();
        uint32_t remaining;
        size_t n = 0;
        if (now >= deadline) {
            return SECNET_ERR_TIMEOUT;
        }
        remaining = (uint32_t)(deadline - now);
        st = secnet_connection_recv(conn, (uint8_t *)payload + total,
                                    hdr.payload_len - total, remaining, &n);
        if (st != SECNET_OK) {
            return st;
        }
        total += n;
    }
    *out_hdr = hdr;
    *out_payload_len = hdr.payload_len;
    return SECNET_OK;
}

secnet_status_t secnet_connection_send_async(secnet_connection_t *conn,
                                             const void *data,
                                             size_t len,
                                             uint32_t timeout_ms,
                                             secnet_io_cb callback,
                                             void *user_data,
                                             secnet_operation_t **out_op) {
    secnet_operation_t *op;

    if (conn == NULL || conn->magic != SECNET_CONN_MAGIC ||
        data == NULL || len == 0 || callback == NULL || out_op == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (conn->state != SECNET_CONN_OPEN) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (len > conn->ctx->config.max_message_size) {
        return SECNET_ERR_LIMIT;
    }
    if (conn->queued_bytes + len > conn->ctx->config.max_queued_bytes) {
        return SECNET_ERR_LIMIT;
    }
    op = (secnet_operation_t *)calloc(1, sizeof(*op));
    if (op == NULL) {
        return SECNET_ERR_NOMEM;
    }
    op->data = (uint8_t *)malloc(len);
    if (op->data == NULL) {
        free(op);
        return SECNET_ERR_NOMEM;
    }
    memcpy(op->data, data, len);
    op->conn = conn;
    op->len = len;
    op->deadline_ms = timeout_ms == 0 ? 0 : secnet_now_ms() + timeout_ms;
    op->cb = callback;
    op->user_data = user_data;
    op->state = 0;
    op->next = NULL;
    if (conn->ops_tail != NULL) {
        conn->ops_tail->next = op;
    } else {
        conn->ops_head = op;
    }
    conn->ops_tail = op;
    conn->queued_bytes += len;
    *out_op = op;
    return SECNET_OK;
}

void secnet_operation_cancel(secnet_operation_t *op) {
    secnet_connection_t *conn;
    secnet_operation_t *p;
    secnet_io_cb cb;
    void *ud;

    if (op == NULL || op->state != 0) {
        return;
    }
    conn = op->conn;
    if (conn == NULL || conn->magic != SECNET_CONN_MAGIC) {
        return;
    }
    p = conn->ops_head;
    if (p == op) {
        conn->ops_head = op->next;
    } else {
        while (p != NULL && p->next != op) {
            p = p->next;
        }
        if (p == NULL) {
            return;
        }
        p->next = op->next;
    }
    if (conn->ops_tail == op) {
        conn->ops_tail = p;
    }
    conn->queued_bytes -= op->len;
    op->state = 3;
    cb = op->cb;
    ud = op->user_data;
    op->next = NULL;
    free(op->data);
    free(op);
    cb(ud, SECNET_ERR_CANCELLED, 0);
}

secnet_status_t secnet_context_poll(secnet_context_t *ctx, uint32_t timeout_ms) {
    secnet_connection_t *conn;

    (void)timeout_ms;
    if (ctx == NULL || ctx->magic != SECNET_CONTEXT_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    for (conn = ctx->conns; conn != NULL; conn = conn->next) {
        secnet_operation_t *op = conn->ops_head;
        size_t n = 0;
        secnet_status_t st;

        if (op == NULL || conn->state != SECNET_CONN_OPEN) {
            continue;
        }
        if (op->deadline_ms != 0 && secnet_now_ms() >= op->deadline_ms) {
            secnet_io_cb cb = op->cb;
            void *ud = op->user_data;
            conn->ops_head = op->next;
            if (conn->ops_tail == op) {
                conn->ops_tail = NULL;
            }
            conn->queued_bytes -= op->len;
            op->state = 3;
            free(op->data);
            free(op);
            cb(ud, SECNET_ERR_TIMEOUT, 0);
            return SECNET_OK;
        }
        st = secnet_sock_send_try(conn->sock, op->data + op->sent,
                                  op->len - op->sent, &n);
        op->sent += n;
        if (st == SECNET_OK && op->sent >= op->len) {
            secnet_io_cb cb = op->cb;
            void *ud = op->user_data;
            size_t total = op->len;
            conn->ops_head = op->next;
            if (conn->ops_tail == op) {
                conn->ops_tail = NULL;
            }
            conn->queued_bytes -= op->len;
            op->state = 3;
            free(op->data);
            free(op);
            cb(ud, SECNET_OK, total);
        } else if (st != SECNET_OK && st != SECNET_ERR_AGAIN) {
            conn->state = SECNET_CONN_FAILED;
        }
        return SECNET_OK;
    }
    return SECNET_OK;
}

void secnet_connection_close(secnet_connection_t *conn) {
    secnet_operation_t *ops;

    if (conn == NULL || conn->magic != SECNET_CONN_MAGIC) {
        return;
    }
    ops = conn->ops_head;
    conn->ops_head = NULL;
    conn->ops_tail = NULL;
    conn->queued_bytes = 0;
    secnet_conn_unregister(conn);
    if (conn->sock != SECNET_INVALID_SOCKET) {
        secnet_sock_close(conn->sock);
    }
    conn->sock = SECNET_INVALID_SOCKET;
    conn->state = SECNET_CONN_CLOSED;
    conn->magic = 0;
    free(conn);
    while (ops != NULL) {
        secnet_operation_t *next = ops->next;
        secnet_io_cb cb = ops->cb;
        void *ud = ops->user_data;
        ops->state = 3;
        ops->next = NULL;
        free(ops->data);
        free(ops);
        cb(ud, SECNET_ERR_INVALID_STATE, 0);
        ops = next;
    }
}

secnet_conn_state_t secnet_connection_state(const secnet_connection_t *conn) {
    if (conn == NULL || conn->magic != SECNET_CONN_MAGIC) {
        return SECNET_CONN_CLOSED;
    }
    return conn->state;
}
