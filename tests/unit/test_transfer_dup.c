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

static void sleep_ms(unsigned ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    nanosleep(&ts, NULL);
}

static void on_io(void *ud, secnet_status_t st, size_t n) {
    (void)ud; (void)st; (void)n;
}

static secnet_tls_context_t *make_tls(const char *dir, int server) {
    secnet_tls_config_t tc;
    secnet_tls_context_t *out = NULL;
    char ca[512], cert[512], key[512];
    secnet_tls_config_init(&tc);
    if (server) {
        tc.mode = SECNET_TLS_SERVER;
        snprintf(cert, sizeof(cert), "%s/server.pem", dir);
        snprintf(key, sizeof(key), "%s/server.key", dir);
        tc.cert_file = cert;
        tc.key_file = key;
    } else {
        tc.mode = SECNET_TLS_CLIENT;
        snprintf(ca, sizeof(ca), "%s/ca.pem", dir);
        tc.ca_file = ca;
    }
    assert(secnet_tls_context_create(&tc, &out) == SECNET_OK);
    return out;
}

static void put_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t get_u32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

#define CHUNK 256u
#define TOTAL (2u * CHUNK)

static void fill(unsigned char *buf, unsigned off) {
    for (size_t i = 0; i < CHUNK; i++) {
        buf[i] = (unsigned char)(((off + i) * 31u + 5u) & 0xffu);
    }
}

static void sender_proc(const char *cert_dir, uint16_t port) {
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_connection_t *conn = NULL;
    secnet_peer_t *peer = NULL;
    secnet_session_t *session = NULL;
    secnet_tls_context_t *cctx;
    secnet_endpoint_t ep;
    secnet_operation_t *op = NULL;
    secnet_transfer_t *tx = NULL;
    unsigned char chunk0[CHUNK], chunk1[CHUNK], dup_payload[CHUNK + 4];
    uint8_t ackbuf[16];
    secnet_frame_header_t hdr;
    uint32_t plen = 0;
    size_t sent = 0;

    fill(chunk0, 0);
    fill(chunk1, CHUNK);

    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    ep.port = port;
    assert(secnet_connect(ctx, &ep, 2000, &conn) == SECNET_OK);
    cctx = make_tls(cert_dir, 0);
    assert(secnet_peer_create(ctx, &ep, &peer) == SECNET_OK);
    assert(secnet_peer_set_connection(peer, conn) == SECNET_OK);
    assert(secnet_peer_set_tls_context(peer, cctx) == SECNET_OK);
    assert(secnet_session_create(ctx, peer, &session) == SECNET_OK);
    assert(secnet_session_establish(session, 3000, on_io, NULL, &op) == SECNET_OK);
    for (int i = 0; i < 1000 &&
         secnet_session_get_state(session) != (secnet_status_t)SECNET_SESSION_ESTABLISHED; i++) {
        secnet_context_poll(ctx, 10);
        sleep_ms(1);
    }
    assert(secnet_session_get_state(session) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);

    assert(secnet_transfer_create(ctx, session, SECNET_XFER_SENDER, TOTAL, CHUNK,
                                  NULL, NULL, &tx) == SECNET_OK);
    assert(secnet_transfer_send(tx, chunk0, CHUNK, 3000, &sent) == SECNET_OK);
    assert(sent == CHUNK);

    /* Inject duplicate DATA frame for seq 0 directly on the connection. */
    put_u32(dup_payload, 0);
    memcpy(dup_payload + 4, chunk0, CHUNK);
    assert(secnet_connection_send_frame(conn, 0x01, dup_payload, sizeof(dup_payload),
                                        3000, &sent) == SECNET_OK);
    /* Receiver re-ACKs the duplicate; consume that ACK frame. */
    assert(secnet_connection_recv_frame(conn, ackbuf, sizeof(ackbuf), 3000,
                                        &hdr, &plen) == SECNET_OK);
    assert(hdr.flags == 0x02 && plen == 4 && get_u32(ackbuf) == 0);

    assert(secnet_transfer_send(tx, chunk1, CHUNK, 3000, &sent) == SECNET_OK);
    assert(sent == CHUNK);
    {
        secnet_transfer_info_t info;
        assert(secnet_transfer_get_info(tx, &info) == SECNET_OK);
        assert(info.state == SECNET_XFER_COMPLETED);
        assert(info.transferred == TOTAL);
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
    secnet_endpoint_t ep;
    secnet_connection_t *server = NULL;
    secnet_peer_t *peer = NULL;
    secnet_session_t *session = NULL;
    secnet_tls_context_t *sctx;
    secnet_operation_t *op = NULL;
    secnet_transfer_t *rx = NULL;
    secnet_transfer_info_t info;
    unsigned char expected[CHUNK];
    unsigned char buf[CHUNK];
    uint16_t port = 0;
    pid_t pid;
    int status = 0;
    size_t got = 0;

    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    listener = NULL;
    for (port = 49152; port < 65535; port++) {
        ep.port = (uint16_t)port;
        if (secnet_listen(ctx, &ep, 8, &listener) == SECNET_OK) {
            break;
        }
    }
    assert(listener != NULL);

    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        sender_proc(cert_dir, port);
        _exit(0);
    }

    assert(secnet_listener_accept(listener, 3000, &server) == SECNET_OK);
    sctx = make_tls(cert_dir, 1);
    assert(secnet_peer_create(ctx, &ep, &peer) == SECNET_OK);
    assert(secnet_peer_set_connection(peer, server) == SECNET_OK);
    assert(secnet_peer_set_tls_context(peer, sctx) == SECNET_OK);
    assert(secnet_session_create(ctx, peer, &session) == SECNET_OK);
    assert(secnet_session_establish(session, 3000, on_io, NULL, &op) == SECNET_OK);
    for (int i = 0; i < 1000 &&
         secnet_session_get_state(session) != (secnet_status_t)SECNET_SESSION_ESTABLISHED; i++) {
        secnet_context_poll(ctx, 10);
        sleep_ms(1);
    }
    assert(secnet_session_get_state(session) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);

    assert(secnet_transfer_create(ctx, session, SECNET_XFER_RECEIVER, TOTAL, CHUNK,
                                  NULL, NULL, &rx) == SECNET_OK);

    fill(expected, 0);
    assert(secnet_transfer_recv(rx, buf, CHUNK, 3000, &got) == SECNET_OK);
    assert(got == CHUNK && memcmp(buf, expected, CHUNK) == 0);

    /* Duplicate chunk 0 was injected: expect AGAIN and a re-ACK, state stays usable. */
    assert(secnet_transfer_recv(rx, buf, CHUNK, 3000, &got) == SECNET_ERR_AGAIN);

    fill(expected, CHUNK);
    assert(secnet_transfer_recv(rx, buf, CHUNK, 3000, &got) == SECNET_OK);
    assert(got == CHUNK && memcmp(buf, expected, CHUNK) == 0);

    assert(secnet_transfer_get_info(rx, &info) == SECNET_OK);
    assert(info.state == SECNET_XFER_COMPLETED);
    assert(info.transferred == TOTAL);

    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    secnet_transfer_destroy(rx);
    secnet_connection_close(server);
    secnet_session_destroy(session);
    secnet_peer_destroy(peer);
    secnet_tls_context_destroy(sctx);
    secnet_listener_close(listener);
    secnet_destroy(ctx);
    printf("Duplicate chunk handling OK\n");
    return 0;
}
