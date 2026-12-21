#define _POSIX_C_SOURCE 200809L
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#include "secnet/secnet.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

typedef struct cb_ctx {
    int calls;
    secnet_status_t last_status;
    size_t last_transferred;
    secnet_connection_t *close_conn;
    secnet_operation_t *cancel_op;
} cb_ctx_t;

static void sleep_ms(unsigned ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    nanosleep(&ts, NULL);
}

static void on_io(void *user_data, secnet_status_t status, size_t transferred) {
    cb_ctx_t *c = (cb_ctx_t *)user_data;
    c->calls++;
    c->last_status = status;
    c->last_transferred = transferred;
    if (c->close_conn != NULL) {
        secnet_connection_t *conn = c->close_conn;
        c->close_conn = NULL;
        secnet_connection_close(conn);
    }
    if (c->cancel_op != NULL) {
        secnet_operation_t *op = c->cancel_op;
        c->cancel_op = NULL;
        secnet_operation_cancel(op);
    }
}

static secnet_listener_t *open_listener(secnet_context_t *ctx, uint16_t *port_out) {
    secnet_endpoint_t ep;
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    for (uint32_t p = 42100; p < 42200; p++) {
        secnet_listener_t *l = NULL;
        ep.port = (uint16_t)p;
        if (secnet_listen(ctx, &ep, 8, &l) == SECNET_OK) {
            *port_out = (uint16_t)p;
            return l;
        }
    }
    return NULL;
}

static void make_conn_pair(secnet_context_t *ctx, secnet_listener_t *listener,
                           secnet_endpoint_t *ep, uint16_t port,
                           secnet_connection_t **out_client,
                           secnet_connection_t **out_server) {
    memset(ep, 0, sizeof(*ep));
    strcpy(ep->host, "127.0.0.1");
    ep->port = port;
    assert(secnet_connect(ctx, ep, 2000, out_client) == SECNET_OK);
    assert(secnet_listener_accept(listener, 2000, out_server) == SECNET_OK);
}

int main(void) {
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_listener_t *listener;
    secnet_endpoint_t ep;
    secnet_connection_t *client = NULL;
    secnet_connection_t *server = NULL;
    uint16_t port = 0;

    secnet_config_init(&cfg);
    cfg.max_connections = 8;
    cfg.max_queued_bytes = 10;
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    listener = open_listener(ctx, &port);
    assert(listener != NULL);

    make_conn_pair(ctx, listener, &ep, port, &client, &server);

    /* Partial header/payload delivery and multiple frames in one stream */
    {
        uint8_t payload[300];
        uint8_t out[400];
        secnet_frame_header_t hdr;
        uint32_t plen = 0;
        size_t flen = 0;
        pid_t pid;
        for (size_t i = 0; i < sizeof(payload); i++) {
            payload[i] = (uint8_t)(i * 7u + 1u);
        }
        pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            uint8_t raw[8];
            secnet_frame_header_t fh = {3, 1, 0x3c};
            size_t hlen = 0;
            size_t sent = 0;
            secnet_connection_t *c = NULL;
            secnet_endpoint_t cep = ep;
            if (secnet_frame_encode(&fh, raw, sizeof(raw), &hlen) != SECNET_OK) _exit(1);
            if (secnet_connect(ctx, &cep, 2000, &c) != SECNET_OK) _exit(2);
            if (secnet_connection_send(c, raw, 2, 2000, &sent) != SECNET_OK) _exit(3);
            sleep_ms(20);
            if (secnet_connection_send(c, raw + 2, 6, 2000, &sent) != SECNET_OK) _exit(4);
            if (secnet_connection_send(c, "Z", 1, 2000, &sent) != SECNET_OK) _exit(5);
            sleep_ms(20);
            if (secnet_connection_send(c, "QQ", 2, 2000, &sent) != SECNET_OK) _exit(6);
            sleep_ms(50);
            secnet_connection_close(c);
            _exit(0);
        }
        {
            secnet_connection_t *raw = NULL;
            int status = 0;
            assert(secnet_listener_accept(listener, 2000, &raw) == SECNET_OK);
            assert(secnet_connection_recv_frame(raw, out, sizeof(out), 2000, &hdr, &plen) == SECNET_OK);
            assert(plen == 3 && hdr.flags == 0x3c && hdr.version == 1);
            assert(memcmp(out, "ZQQ", 3) == 0);
            assert(waitpid(pid, &status, 0) == pid);
            assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
            secnet_connection_close(raw);
        }
        assert(secnet_connection_send_frame(client, 1, payload, 300, 2000, &flen) == SECNET_OK);
        assert(flen == 308);
        assert(secnet_connection_recv_frame(server, out, sizeof(out), 2000, &hdr, &plen) == SECNET_OK);
        assert(plen == 300 && hdr.flags == 1 && hdr.version == 1);
        assert(memcmp(out, payload, 300) == 0);
        assert(secnet_connection_send_frame(server, 2, "abc", 3, 2000, &flen) == SECNET_OK);
        assert(secnet_connection_send_frame(server, 3, "defg", 4, 2000, &flen) == SECNET_OK);
        assert(secnet_connection_recv_frame(client, out, sizeof(out), 2000, &hdr, &plen) == SECNET_OK);
        assert(plen == 3 && hdr.flags == 2 && memcmp(out, "abc", 3) == 0);
        assert(secnet_connection_recv_frame(client, out, sizeof(out), 2000, &hdr, &plen) == SECNET_OK);
        assert(plen == 4 && hdr.flags == 3 && memcmp(out, "defg", 4) == 0);
        assert(secnet_connection_send_frame(client, 0, out, cfg.max_message_size + 1, 2000, &flen) == SECNET_ERR_LIMIT);
    }

    /* Backpressure: queue fills up, second operation fails with LIMIT */
    {
        cb_ctx_t c = {0};
        secnet_operation_t *op = NULL;
        uint8_t data[10] = {0};
        /* First operation: queues 10 bytes (limit is 10) */
        assert(secnet_connection_send_async(client, data, 10, 1000, on_io, &c, &op) == SECNET_OK);
        /* Second operation: would exceed limit (10+10=20 > 10) */
        assert(secnet_connection_send_async(client, data, 10, 1000, on_io, &c, &op) == SECNET_ERR_LIMIT);
        assert(c.calls == 0);
        /* Cancel the first operation so its callback doesn't reference out-of-scope c */
        secnet_operation_cancel(op);
        assert(c.calls == 1 && c.last_status == SECNET_ERR_CANCELLED);
    }

    secnet_connection_close(client);
    secnet_connection_close(server);
    make_conn_pair(ctx, listener, &ep, port, &client, &server);

    /* Timeout via poll */
    {
        cb_ctx_t c = {0};
        secnet_operation_t *op = NULL;
        uint8_t data[4] = "tmo";
        assert(secnet_connection_send_async(client, data, 4, 1, on_io, &c, &op) == SECNET_OK);
        sleep_ms(5);
        assert(secnet_context_poll(ctx, 0) == SECNET_OK);
        assert(c.calls == 1 && c.last_status == SECNET_ERR_TIMEOUT);
    }

    secnet_connection_close(client);
    secnet_connection_close(server);
    make_conn_pair(ctx, listener, &ep, port, &client, &server);

    /* Reentrancy: completion callback cancels a queued operation */
    {
        cb_ctx_t c = {0};
        secnet_operation_t *op1 = NULL;
        secnet_operation_t *op2 = NULL;
        uint8_t data[4] = "abc";
        assert(secnet_connection_send_async(client, data, 3, 500, on_io, &c, &op1) == SECNET_OK);
        assert(secnet_connection_send_async(client, data, 2, 500, on_io, &c, &op2) == SECNET_OK);
        c.cancel_op = op2;
        assert(secnet_context_poll(ctx, 0) == SECNET_OK);
        assert(c.calls == 2);
        assert(c.last_status == SECNET_ERR_CANCELLED);
    }

    secnet_connection_close(client);
    secnet_connection_close(server);
    make_conn_pair(ctx, listener, &ep, port, &client, &server);

    /* Shutdown during active operation invokes callback, then destroys conn */
    {
        cb_ctx_t c = {0};
        secnet_operation_t *op = NULL;
        uint8_t data[8] = "bye";
        assert(secnet_connection_send_async(client, data, 3, 1000, on_io, &c, &op) == SECNET_OK);
        secnet_connection_close(client);
        client = NULL;
        assert(c.calls == 1 && c.last_status == SECNET_ERR_INVALID_STATE);
        assert(secnet_connection_state(client) == SECNET_CONN_CLOSED);
    }

    secnet_connection_close(server);
    secnet_listener_close(listener);
    secnet_destroy(ctx);

    /* Connection limit enforcement */
    secnet_config_init(&cfg);
    cfg.max_connections = 2;
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    listener = open_listener(ctx, &port);
    assert(listener != NULL);
    ep.port = port;
    assert(secnet_connect(ctx, &ep, 2000, &client) == SECNET_OK);
    assert(secnet_listener_accept(listener, 2000, &server) == SECNET_OK);
    {
        secnet_connection_t *second = NULL;
        assert(secnet_connect(ctx, &ep, 100, &second) == SECNET_ERR_LIMIT);
        assert(second == NULL);
        assert(secnet_listener_accept(listener, 30, &second) == SECNET_ERR_LIMIT);
    }
    secnet_connection_close(client);
    secnet_connection_close(server);
    secnet_listener_close(listener);
    secnet_destroy(ctx);
    printf("async/framing tests passed\n");
    return 0;
}
