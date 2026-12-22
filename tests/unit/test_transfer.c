#define _POSIX_C_SOURCE 200809L
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#include "secnet/secnet.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void progress_cb(void *ud, const secnet_transfer_info_t *info) {
    (void)ud;
    (void)info;
}

static void dummy_cb(void *ud, secnet_status_t st, size_t n) {
    (void)ud; (void)st; (void)n;
}

static void sleep_ms(unsigned ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    nanosleep(&ts, NULL);
}

static secnet_listener_t *open_listener(secnet_context_t *ctx, uint16_t *port_out) {
    secnet_endpoint_t ep;
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    for (uint32_t p = 49152; p < 65535; p++) {
        secnet_listener_t *l = NULL;
        ep.port = (uint16_t)p;
        if (secnet_listen(ctx, &ep, 8, &l) == SECNET_OK) {
            *port_out = (uint16_t)p;
            return l;
        }
    }
    return NULL;
}

static void make_tls_ctx(const char *cert_dir, secnet_tls_mode_t mode,
                         secnet_tls_context_t **out) {
    secnet_tls_config_t tc;
    char ca[512], cert[512], key[512];
    secnet_tls_config_init(&tc);
    tc.mode = mode;
    if (mode == SECNET_TLS_CLIENT) {
        snprintf(ca, sizeof(ca), "%s/ca.pem", cert_dir);
        tc.ca_file = ca;
    } else {
        snprintf(cert, sizeof(cert), "%s/server.pem", cert_dir);
        snprintf(key, sizeof(key), "%s/server.key", cert_dir);
        tc.cert_file = cert;
        tc.key_file = key;
    }
    assert(secnet_tls_context_create(&tc, out) == SECNET_OK);
}

static void run_sender(const char *cert_dir, uint16_t port) {
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_connection_t *conn = NULL;
    secnet_peer_t *peer = NULL;
    secnet_session_t *session = NULL;
    secnet_tls_context_t *cctx = NULL;
    secnet_transfer_t *tx = NULL;
    secnet_endpoint_t ep;
    secnet_operation_t *op = NULL;
    char payload[1024];

    for (size_t i = 0; i < sizeof(payload); i++) {
        payload[i] = (char)(i % 256);
    }
    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    ep.port = port;
    assert(secnet_connect(ctx, &ep, 2000, &conn) == SECNET_OK);
    make_tls_ctx(cert_dir, SECNET_TLS_CLIENT, &cctx);
    assert(secnet_peer_create(ctx, &ep, &peer) == SECNET_OK);
    assert(secnet_peer_set_connection(peer, conn) == SECNET_OK);
    assert(secnet_peer_set_tls_context(peer, cctx) == SECNET_OK);
    assert(secnet_session_create(ctx, peer, &session) == SECNET_OK);
    assert(secnet_session_establish(session, 2000, dummy_cb, NULL, &op) == SECNET_OK);
    for (int i = 0; i < 500 &&
         secnet_session_get_state(session) != (secnet_status_t)SECNET_SESSION_ESTABLISHED; i++) {
        secnet_context_poll(ctx, 10);
        sleep_ms(1);
    }
    assert(secnet_session_get_state(session) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);

    {
        const char *hello = "pre-transfer-message";
        char msg[64];
        size_t mlen = 0;
        assert(secnet_connection_send_message(conn, hello, strlen(hello), 2000) == SECNET_OK);
        (void)msg; (void)mlen;
    }
    assert(secnet_transfer_create(ctx, session, SECNET_XFER_SENDER,
                                  sizeof(payload), 256, progress_cb, NULL,
                                  &tx) == SECNET_OK);
    /* A session allows one active transfer at a time (framing is interleaved otherwise). */
    {
        secnet_transfer_t *second = NULL;
        assert(secnet_transfer_create(ctx, session, SECNET_XFER_SENDER,
                                      16, 16, NULL, NULL, &second) == SECNET_ERR_INVALID_STATE);
        assert(second == NULL);
    }
    size_t total_sent = 0;
    while (total_sent < sizeof(payload)) {
        size_t chunk = sizeof(payload) - total_sent;
        size_t sent = 0;
        if (chunk > 256) {
            chunk = 256;
        }
        assert(secnet_transfer_send(tx, payload + total_sent, chunk, 2000, &sent) == SECNET_OK);
        assert(sent == chunk);
        total_sent += sent;
    }
    {
        secnet_transfer_info_t info;
        assert(secnet_transfer_get_info(tx, &info) == SECNET_OK);
        assert(info.state == SECNET_XFER_COMPLETED);
        assert(info.transferred == sizeof(payload));
    }
    secnet_transfer_destroy(tx);
    secnet_connection_close(conn);
    secnet_session_destroy(session);
    secnet_peer_destroy(peer);
    secnet_tls_context_destroy(cctx);
    secnet_destroy(ctx);
}

int main(int argc, char **argv) {
    const char *cert_dir = argc > 1 ? argv[1] : "tests/certs";
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_listener_t *listener;
    secnet_connection_t *server = NULL;
    secnet_peer_t *server_peer = NULL;
    secnet_session_t *server_session = NULL;
    secnet_tls_context_t *sctx = NULL;
    secnet_transfer_t *rx = NULL;
    secnet_transfer_info_t info;
    secnet_endpoint_t ep;
    secnet_operation_t *sop = NULL;
    uint16_t port = 0;
    char payload[1024];
    char recv_buf[256];
    pid_t pid;
    int status = 0;

    (void)argc;
    for (size_t i = 0; i < sizeof(payload); i++) {
        payload[i] = (char)(i % 256);
    }

    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    listener = open_listener(ctx, &port);
    assert(listener != NULL);

    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        run_sender(cert_dir, port);
        _exit(0);
    }

    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    ep.port = port;
    assert(secnet_listener_accept(listener, 2000, &server) == SECNET_OK);

    make_tls_ctx(cert_dir, SECNET_TLS_SERVER, &sctx);
    assert(secnet_peer_create(ctx, &ep, &server_peer) == SECNET_OK);
    assert(secnet_peer_set_connection(server_peer, server) == SECNET_OK);
    assert(secnet_peer_set_tls_context(server_peer, sctx) == SECNET_OK);
    assert(secnet_session_create(ctx, server_peer, &server_session) == SECNET_OK);
    assert(secnet_session_establish(server_session, 2000, dummy_cb, NULL, &sop) == SECNET_OK);

    for (int i = 0; i < 500 &&
         secnet_session_get_state(server_session) != (secnet_status_t)SECNET_SESSION_ESTABLISHED; i++) {
        secnet_context_poll(ctx, 10);
        sleep_ms(1);
    }
    assert(secnet_session_get_state(server_session) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);

    assert(secnet_transfer_create(ctx, server_session, SECNET_XFER_RECEIVER,
                                  sizeof(payload), 256, progress_cb, NULL,
                                  &rx) == SECNET_OK);

    {
        char msg[64];
        size_t mlen = 0;
        assert(secnet_connection_recv_message(server, msg, sizeof(msg), 2000,
                                              &mlen) == SECNET_OK);
        assert(mlen == strlen("pre-transfer-message"));
        assert(memcmp(msg, "pre-transfer-message", mlen) == 0);
    }

    /* Peer destroy must be rejected while a transfer references its session. */
    assert(secnet_peer_destroy(server_peer) == SECNET_ERR_INVALID_STATE);

    size_t total_recv = 0;
    while (total_recv < sizeof(payload)) {
        size_t recv = 0;
        assert(secnet_transfer_recv(rx, recv_buf, sizeof(recv_buf), 2000, &recv) == SECNET_OK);
        assert(recv > 0);
        assert(memcmp(recv_buf, payload + total_recv, recv) == 0);
        total_recv += recv;
    }
    assert(total_recv == sizeof(payload));
    assert(secnet_transfer_get_info(rx, &info) == SECNET_OK);
    assert(info.state == SECNET_XFER_COMPLETED);
    assert(info.transferred == sizeof(payload));

    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    secnet_transfer_destroy(rx);

    /* After the connection is lost, an unfinished transfer fails explicitly. */
    {
        secnet_transfer_t *rx2 = NULL;
        secnet_transfer_info_t info2;
        char b[16];
        size_t got = 0;
        assert(secnet_transfer_create(ctx, server_session, SECNET_XFER_RECEIVER,
                                      16, 16, NULL, NULL, &rx2) == SECNET_OK);
        secnet_connection_close(server);
        assert(secnet_transfer_recv(rx2, b, sizeof(b), 100, &got) == SECNET_ERR_INVALID_STATE);
        assert(secnet_transfer_get_info(rx2, &info2) == SECNET_OK);
        assert(info2.state == SECNET_XFER_FAILED);
        assert(secnet_transfer_destroy(rx2) == SECNET_OK);
    }
    secnet_session_destroy(server_session);
    secnet_peer_destroy(server_peer);
    secnet_tls_context_destroy(sctx);
    secnet_listener_close(listener);
    secnet_destroy(ctx);

    printf("End-to-end TLS transfer OK\n");
    return 0;
}
