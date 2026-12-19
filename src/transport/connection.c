#include "internal/secnet_internal.h"
#include "internal/secnet_socket.h"

#include <stdlib.h>
#include <string.h>

static int endpoint_valid(const secnet_endpoint_t *endpoint) {
    return memchr(endpoint->host, '\0', SECNET_HOST_MAX) != NULL;
}

struct secnet_listener {
    secnet_context_t *ctx;
    secnet_socket_t sock;
};

struct secnet_connection {
    secnet_context_t *ctx;
    secnet_socket_t sock;
    secnet_conn_state_t state;
};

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
    l->ctx = ctx;
    l->sock = sock;
    *out_listener = l;
    return SECNET_OK;
}

secnet_status_t secnet_listener_accept(secnet_listener_t *listener,
                                       uint32_t timeout_ms,
                                       secnet_connection_t **out_conn) {
    secnet_connection_t *c;
    secnet_socket_t sock = SECNET_INVALID_SOCKET;
    secnet_status_t st;

    if (listener == NULL || out_conn == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    st = secnet_sock_accept(listener->sock, timeout_ms, &sock);
    if (st != SECNET_OK) {
        return st;
    }
    c = (secnet_connection_t *)calloc(1, sizeof(*c));
    if (c == NULL) {
        secnet_sock_close(sock);
        return SECNET_ERR_NOMEM;
    }
    c->ctx = listener->ctx;
    c->sock = sock;
    c->state = SECNET_CONN_OPEN;
    *out_conn = c;
    return SECNET_OK;
}

void secnet_listener_close(secnet_listener_t *listener) {
    if (listener == NULL) {
        return;
    }
    secnet_sock_close(listener->sock);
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
    c->ctx = ctx;
    c->sock = sock;
    c->state = SECNET_CONN_OPEN;
    *out_conn = c;
    return SECNET_OK;
}

secnet_status_t secnet_connection_send(secnet_connection_t *conn,
                                       const void *data, size_t len,
                                       uint32_t timeout_ms,
                                       size_t *out_sent) {
    if (conn == NULL || data == NULL || out_sent == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (conn->state != SECNET_CONN_OPEN) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (len > conn->ctx->config.max_message_size) {
        return SECNET_ERR_LIMIT;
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
    if (conn == NULL || buf == NULL || out_received == NULL) {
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

secnet_conn_state_t secnet_connection_state(const secnet_connection_t *conn) {
    if (conn == NULL) {
        return SECNET_CONN_CLOSED;
    }
    return conn->state;
}

void secnet_connection_close(secnet_connection_t *conn) {
    if (conn == NULL) {
        return;
    }
    secnet_sock_close(conn->sock);
    conn->sock = SECNET_INVALID_SOCKET;
    conn->state = SECNET_CONN_CLOSED;
    free(conn);
}
