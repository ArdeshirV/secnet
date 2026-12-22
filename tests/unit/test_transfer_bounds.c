#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#endif
#include "secnet/secnet.h"
#include "test_compat.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void dummy_cb(void *ud, secnet_status_t st, size_t n) {
    (void)ud; (void)st; (void)n;
}

static void put_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void fill(uint8_t *b, size_t n, unsigned seed) {
    for (size_t i = 0; i < n; i++) {
        b[i] = (uint8_t)((i * 17u + seed) & 0xffu);
    }
}

static secnet_tls_context_t *make_tls(const char *dir, int server) {
    secnet_tls_config_t tc;
    secnet_tls_context_t *out = NULL;
    char ca[600], cert[600], key[600];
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

typedef struct pair {
    secnet_context_t *ctx;
    secnet_listener_t *listener;
    secnet_connection_t *client, *server;
    secnet_peer_t *cpeer, *speer;
    secnet_session_t *csess, *ssess;
    secnet_tls_context_t *ctls, *stls;
    uint16_t port;
} pair_t;

static void pair_up(pair_t *p, const char *cert_dir) {
    secnet_config_t cfg;
    secnet_endpoint_t ep;
    secnet_operation_t *op = NULL;
    memset(p, 0, sizeof(*p));
    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &p->ctx) == SECNET_OK);
    assert(secnet_start(p->ctx) == SECNET_OK);
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    for (uint32_t port = 49152; port < 65535; port++) {
        secnet_listener_t *l = NULL;
        ep.port = (uint16_t)port;
        if (secnet_listen(p->ctx, &ep, 8, &l) == SECNET_OK) {
            p->listener = l;
            p->port = (uint16_t)port;
            break;
        }
    }
    assert(p->listener != NULL);
    assert(secnet_connect(p->ctx, &ep, 2000, &p->client) == SECNET_OK);
    assert(secnet_listener_accept(p->listener, 2000, &p->server) == SECNET_OK);
    p->ctls = make_tls(cert_dir, 0);
    p->stls = make_tls(cert_dir, 1);
    assert(secnet_peer_create(p->ctx, &ep, &p->cpeer) == SECNET_OK);
    assert(secnet_peer_set_connection(p->cpeer, p->client) == SECNET_OK);
    assert(secnet_peer_set_tls_context(p->cpeer, p->ctls) == SECNET_OK);
    assert(secnet_session_create(p->ctx, p->cpeer, &p->csess) == SECNET_OK);
    assert(secnet_peer_create(p->ctx, &ep, &p->speer) == SECNET_OK);
    assert(secnet_peer_set_connection(p->speer, p->server) == SECNET_OK);
    assert(secnet_peer_set_tls_context(p->speer, p->stls) == SECNET_OK);
    assert(secnet_session_create(p->ctx, p->speer, &p->ssess) == SECNET_OK);
    assert(secnet_session_establish(p->csess, 3000, dummy_cb, NULL, &op) == SECNET_OK);
    assert(secnet_session_establish(p->ssess, 3000, dummy_cb, NULL, &op) == SECNET_OK);
    for (int i = 0; i < 3000; i++) {
        if (secnet_session_get_state(p->csess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED &&
            secnet_session_get_state(p->ssess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED) {
            break;
        }
        secnet_context_poll(p->ctx, 5);
        secnet_test_sleep_ms(1);
    }
    assert(secnet_session_get_state(p->csess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);
    assert(secnet_session_get_state(p->ssess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);
}

static void pair_down(pair_t *p) {
    secnet_connection_close(p->client);
    secnet_connection_close(p->server);
    secnet_session_destroy(p->csess);
    secnet_session_destroy(p->ssess);
    secnet_peer_destroy(p->cpeer);
    secnet_peer_destroy(p->speer);
    secnet_tls_context_destroy(p->ctls);
    secnet_tls_context_destroy(p->stls);
    secnet_listener_close(p->listener);
    secnet_destroy(p->ctx);
}

static secnet_transfer_t *make_rx(pair_t *p, uint64_t total, uint32_t chunk) {
    secnet_transfer_t *rx = NULL;
    assert(secnet_transfer_create(p->ctx, p->ssess, SECNET_XFER_RECEIVER,
                                  total, chunk, NULL, NULL, &rx) == SECNET_OK);
    return rx;
}

static void send_frame_only(pair_t *p, uint32_t seq, size_t len, unsigned seed) {
    uint8_t payload[4 + 1024];
    size_t sent = 0;
    assert(len <= 1024);
    put_u32(payload, seq);
    fill(payload + 4, len, seed);
    assert(secnet_connection_send_frame(p->client, 0x01, payload,
                                        (uint32_t)(len + 4), 2000, &sent) == SECNET_OK);
}

static void consume_ack(pair_t *p) {
    uint8_t rx[64];
    secnet_frame_header_t hdr;
    uint32_t plen = 0;
    assert(secnet_connection_recv_frame(p->client, rx, sizeof(rx), 2000,
                                        &hdr, &plen) == SECNET_OK);
    assert(hdr.flags == 0x02 && plen == 4);
}

int main(int argc, char **argv) {
    const char *cert_dir = argc > 1 ? argv[1] : "";
    pair_t p;
    secnet_transfer_t *rx;
    uint8_t buf[1024];
    size_t got = 0;
    secnet_transfer_info_t info;

    if (cert_dir[0] == '\0') {
        printf("transfer_bounds: no cert dir, skipped\n");
        return 0;
    }

    /* 1. Chunk longer than declared total -> LIMIT */
    pair_up(&p, cert_dir);
    rx = make_rx(&p, 512, 1024);
    send_frame_only(&p, 0, 600, 1);
    assert(secnet_transfer_recv(rx, buf, sizeof(buf), 2000, &got) == SECNET_ERR_LIMIT);
    assert(secnet_transfer_get_info(rx, &info) == SECNET_OK);
    assert(info.state == SECNET_XFER_FAILED);
    assert(secnet_transfer_destroy(rx) == SECNET_OK);
    pair_down(&p);

    /* 2. Zero-length DATA chunk -> INVALID_STATE */
    pair_up(&p, cert_dir);
    rx = make_rx(&p, 512, 1024);
    send_frame_only(&p, 0, 0, 2);
    assert(secnet_transfer_recv(rx, buf, sizeof(buf), 2000, &got) == SECNET_ERR_INVALID_STATE);
    assert(secnet_transfer_get_info(rx, &info) == SECNET_OK);
    assert(info.state == SECNET_XFER_FAILED);
    assert(secnet_transfer_destroy(rx) == SECNET_OK);
    pair_down(&p);

    /* 3. Exact total across chunks succeeds; over-total second chunk -> LIMIT */
    pair_up(&p, cert_dir);
    rx = make_rx(&p, 512, 1024);
    send_frame_only(&p, 0, 256, 3);
    assert(secnet_transfer_recv(rx, buf, sizeof(buf), 2000, &got) == SECNET_OK);
    consume_ack(&p);
    assert(got == 256);
    send_frame_only(&p, 1, 256, 4);
    assert(secnet_transfer_recv(rx, buf, sizeof(buf), 2000, &got) == SECNET_OK);
    consume_ack(&p);
    assert(got == 256);
    assert(secnet_transfer_get_info(rx, &info) == SECNET_OK);
    assert(info.state == SECNET_XFER_COMPLETED && info.transferred == 512);
    assert(secnet_transfer_destroy(rx) == SECNET_OK);

    rx = make_rx(&p, 512, 1024);
    send_frame_only(&p, 0, 256, 5);
    assert(secnet_transfer_recv(rx, buf, sizeof(buf), 2000, &got) == SECNET_OK);
    consume_ack(&p);
    send_frame_only(&p, 1, 300, 6);
    assert(secnet_transfer_recv(rx, buf, sizeof(buf), 2000, &got) == SECNET_ERR_LIMIT);
    assert(secnet_transfer_get_info(rx, &info) == SECNET_OK);
    assert(info.state == SECNET_XFER_FAILED);
    assert(secnet_transfer_destroy(rx) == SECNET_OK);
    pair_down(&p);

    printf("Transfer bounds tests OK\n");
    return 0;
}
