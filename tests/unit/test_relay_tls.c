#define _POSIX_C_SOURCE 200809L
#include "secnet/secnet.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static void sleep_ms(unsigned ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    nanosleep(&ts, NULL);
}

static int g_calls = 0;

static void on_io(void *ud, secnet_status_t st, size_t n) {
    (void)ud; (void)st; (void)n;
    g_calls++;
}

int main(int argc, char **argv) {
    const char *cert_dir = argc > 1 ? argv[1] : "tests/certs";
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_relay_config_t rc;
    secnet_relay_t *relay = NULL;
    secnet_endpoint_t ep;
    secnet_connection_t *c1 = NULL, *c2 = NULL;
    secnet_peer_t *p1 = NULL, *p2 = NULL;
    secnet_session_t *s1 = NULL, *s2 = NULL;
    secnet_tls_context_t *cctx = NULL, *sctx = NULL;
    secnet_tls_config_t tc;
    secnet_operation_t *op = NULL;
    char ca[512], cert[512], key[512];
    uint16_t port = 48620;
    int ok1 = 0, ok2 = 0;

    snprintf(ca, sizeof(ca), "%s/ca.pem", cert_dir);
    snprintf(cert, sizeof(cert), "%s/server.pem", cert_dir);
    snprintf(key, sizeof(key), "%s/server.key", cert_dir);

    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);

    secnet_relay_config_init(&rc);
    rc.bind_host = "127.0.0.1";
    rc.max_pairs = 2;
    relay = NULL;
    for (uint32_t p = 48620; p < 48720 && relay == NULL; p++) {
        rc.port = (uint16_t)p;
        if (secnet_relay_start(ctx, &rc, &relay) == SECNET_OK) {
            port = (uint16_t)p;
        }
    }
    assert(relay != NULL);

    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    ep.port = port;

    assert(secnet_connection_connect_relay(ctx, &ep, "tlsroom", 2000, &c1) == SECNET_OK);
    assert(secnet_connection_connect_relay(ctx, &ep, "tlsroom", 2000, &c2) == SECNET_OK);
    for (int i = 0; i < 20; i++) {
        secnet_relay_poll(relay, 5);
    }

    secnet_tls_config_init(&tc);
    tc.mode = SECNET_TLS_CLIENT;
    tc.ca_file = ca;
    assert(secnet_tls_context_create(&tc, &cctx) == SECNET_OK);
    secnet_tls_config_init(&tc);
    tc.mode = SECNET_TLS_SERVER;
    tc.cert_file = cert;
    tc.key_file = key;
    assert(secnet_tls_context_create(&tc, &sctx) == SECNET_OK);

    assert(secnet_peer_create(ctx, &ep, &p1) == SECNET_OK);
    assert(secnet_peer_set_connection(p1, c1) == SECNET_OK);
    assert(secnet_peer_set_tls_context(p1, cctx) == SECNET_OK);
    assert(secnet_peer_create(ctx, &ep, &p2) == SECNET_OK);
    assert(secnet_peer_set_connection(p2, c2) == SECNET_OK);
    assert(secnet_peer_set_tls_context(p2, sctx) == SECNET_OK);
    assert(secnet_session_create(ctx, p1, &s1) == SECNET_OK);
    assert(secnet_session_create(ctx, p2, &s2) == SECNET_OK);
    assert(secnet_session_establish(s1, 5000, on_io, NULL, &op) == SECNET_OK);
    assert(secnet_session_establish(s2, 5000, on_io, NULL, &op) == SECNET_OK);

    for (int i = 0; i < 2000; i++) {
        if (secnet_session_get_state(s1) == (secnet_status_t)SECNET_SESSION_ESTABLISHED &&
            secnet_session_get_state(s2) == (secnet_status_t)SECNET_SESSION_ESTABLISHED) {
            break;
        }
        secnet_relay_poll(relay, 2);
        secnet_context_poll(ctx, 2);
        sleep_ms(1);
    }
    assert(secnet_session_get_state(s1) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);
    assert(secnet_session_get_state(s2) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);
    assert(g_calls == 2);

    /* Framed data through TLS through relay. */
    {
        const char *msg = "tls-through-relay";
        size_t n = 0;
        char buf[64];
        size_t got = 0;
        uint32_t plen = 0;
        secnet_frame_header_t hdr;

        assert(secnet_connection_send_frame(c1, 0x00, msg, (uint32_t)strlen(msg),
                                            2000, &n) == SECNET_OK);
        (void)got;
        (void)plen;
        (void)hdr;
        for (int i = 0; i < 2000; i++) {
            secnet_relay_poll(relay, 2);
            if (secnet_connection_recv_frame(c2, buf, sizeof(buf), 5, &hdr, &plen) == SECNET_OK) {
                assert(plen == strlen(msg));
                assert(memcmp(buf, msg, plen) == 0);
                ok1 = 1;
                break;
            }
            sleep_ms(1);
        }
        assert(ok1);
    }
    {
        const char *msg = "reply-through-relay";
        size_t n = 0;
        char buf[64];
        uint32_t plen = 0;
        secnet_frame_header_t hdr;

        assert(secnet_connection_send_frame(c2, 0x00, msg, (uint32_t)strlen(msg),
                                            2000, &n) == SECNET_OK);
        for (int i = 0; i < 2000; i++) {
            secnet_relay_poll(relay, 2);
            if (secnet_connection_recv_frame(c1, buf, sizeof(buf), 5, &hdr, &plen) == SECNET_OK) {
                assert(plen == strlen(msg));
                assert(memcmp(buf, msg, plen) == 0);
                ok2 = 1;
                break;
            }
            sleep_ms(1);
        }
        assert(ok2);
    }

    /* Peer authentication captured fingerprint on the client side. */
    {
        secnet_peer_info_t pinfo;
        assert(secnet_peer_get_info(p1, &pinfo) == SECNET_OK);
        assert(pinfo.authenticated == 1);
        assert(strlen(pinfo.cert_fingerprint) == 64);
    }

    secnet_connection_close(c1);
    secnet_connection_close(c2);
    secnet_session_destroy(s1);
    secnet_session_destroy(s2);
    secnet_peer_destroy(p1);
    secnet_peer_destroy(p2);
    secnet_tls_context_destroy(cctx);
    secnet_tls_context_destroy(sctx);
    secnet_relay_stop(relay);
    secnet_destroy(ctx);
    printf("TLS through relay OK\n");
    return 0;
}
