#define _POSIX_C_SOURCE 200809L
#include "secnet/secnet.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "test_compat.h"

static void sleep_ms(unsigned ms) { secnet_test_sleep_ms(ms); }

typedef struct cbres {
    int calls;
    secnet_status_t status;
} cbres_t;

static void on_io(void *ud, secnet_status_t st, size_t n) {
    cbres_t *r = (cbres_t *)ud;
    (void)n;
    r->calls++;
    r->status = st;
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

static secnet_tls_context_t *make_tls(const char *cert_dir, int server) {
    secnet_tls_config_t tc;
    secnet_tls_context_t *out = NULL;
    char ca[512], cert[512], key[512];
    secnet_tls_config_init(&tc);
    if (server) {
        tc.mode = SECNET_TLS_SERVER;
        snprintf(cert, sizeof(cert), "%s/server.pem", cert_dir);
        snprintf(key, sizeof(key), "%s/server.key", cert_dir);
        tc.cert_file = cert;
        tc.key_file = key;
    } else {
        tc.mode = SECNET_TLS_CLIENT;
        snprintf(ca, sizeof(ca), "%s/ca.pem", cert_dir);
        tc.ca_file = ca;
    }
    assert(secnet_tls_context_create(&tc, &out) == SECNET_OK);
    return out;
}

int main(int argc, char **argv) {
    const char *cert_dir = argc > 1 ? argv[1] : "tests/certs";
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_listener_t *listener;
    secnet_endpoint_t ep;
    secnet_connection_t *client = NULL, *server = NULL;
    secnet_peer_t *cpeer = NULL, *speer = NULL;
    secnet_session_t *csess = NULL, *ssess = NULL;
    secnet_tls_context_t *cctx, *sctx;
    secnet_operation_t *op = NULL;
    cbres_t ccb = {0}, scb = {0};
    uint16_t port = 0;

    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    listener = open_listener(ctx, &port);
    assert(listener != NULL);

    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    ep.port = port;
    assert(secnet_connect(ctx, &ep, 2000, &client) == SECNET_OK);
    assert(secnet_listener_accept(listener, 2000, &server) == SECNET_OK);

    cctx = make_tls(cert_dir, 0);
    sctx = make_tls(cert_dir, 1);
    assert(secnet_peer_create(ctx, &ep, &cpeer) == SECNET_OK);
    assert(secnet_peer_set_connection(cpeer, client) == SECNET_OK);
    assert(secnet_peer_set_tls_context(cpeer, cctx) == SECNET_OK);
    assert(secnet_peer_create(ctx, &ep, &speer) == SECNET_OK);
    assert(secnet_peer_set_connection(speer, server) == SECNET_OK);
    assert(secnet_peer_set_tls_context(speer, sctx) == SECNET_OK);
    assert(secnet_session_create(ctx, cpeer, &csess) == SECNET_OK);
    assert(secnet_session_create(ctx, speer, &ssess) == SECNET_OK);
    assert(secnet_session_establish(csess, 2000, on_io, &ccb, &op) == SECNET_OK);
    assert(secnet_session_establish(ssess, 2000, on_io, &scb, &op) == SECNET_OK);
    for (int i = 0; i < 500 && (ccb.calls == 0 || scb.calls == 0); i++) {
        secnet_context_poll(ctx, 10);
        sleep_ms(1);
    }
    assert(ccb.calls == 1 && ccb.status == SECNET_OK);
    assert(scb.calls == 1 && scb.status == SECNET_OK);
    assert(secnet_session_get_state(csess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);
    assert(secnet_session_get_state(ssess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);
    {
        secnet_peer_info_t pinfo;
        assert(secnet_peer_get_info(cpeer, &pinfo) == SECNET_OK);
        assert(pinfo.authenticated == 1);
        assert(pinfo.state == SECNET_PEER_AUTHENTICATED);
        assert(strlen(pinfo.cert_fingerprint) == 64);
        assert(secnet_peer_get_info(speer, &pinfo) == SECNET_OK);
        assert(pinfo.authenticated == 0);
    }

    /* A pending connection operation must not be overwritten by session close:
     * close returns INVALID_STATE and the operation still completes normally. */
    {
        cbres_t pcb = {0};
        cbres_t ccb2 = {0};
        secnet_operation_t *send_op = NULL;
        assert(secnet_connection_send_async(client, "pending", 7, 5000, on_io,
                                            &pcb, &send_op) == SECNET_OK);
        assert(secnet_session_close(csess, 2000, on_io, &ccb2, &op) ==
               SECNET_ERR_INVALID_STATE);
        assert(secnet_session_get_state(csess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);
        for (int i = 0; i < 500 && pcb.calls == 0; i++) {
            secnet_context_poll(ctx, 10);
            sleep_ms(1);
        }
        assert(pcb.calls == 1 && pcb.status == SECNET_OK);
        assert(ccb2.calls == 0);
        /* Drain the sent frame on the server side. */
        {
            char rb[32];
            size_t got = 0;
            assert(secnet_connection_recv(server, rb, sizeof(rb), 2000, &got) == SECNET_OK);
            assert(got == 7);
        }
    }

    /* Peer destroy must be rejected while its session is active. */
    {
        cbres_t dummy = {0};
        cbres_t dummy2 = {0};
        assert(secnet_session_close(csess, 2000, on_io, &dummy, &op) == SECNET_OK);
        assert(secnet_session_destroy(csess) == SECNET_ERR_INVALID_STATE);
        assert(secnet_session_close(ssess, 2000, on_io, &dummy2, &op) == SECNET_OK);
        for (int i = 0; i < 500 && (dummy.calls == 0 || dummy2.calls == 0); i++) {
            secnet_context_poll(ctx, 10);
            sleep_ms(1);
        }
        assert(dummy.calls == 1);
        assert(dummy2.calls == 1);
        assert(secnet_session_get_state(csess) == (secnet_status_t)SECNET_SESSION_CLOSED);
        assert(secnet_session_get_state(ssess) == (secnet_status_t)SECNET_SESSION_CLOSED);
    }

    assert(secnet_session_destroy(csess) == SECNET_OK);
    assert(secnet_session_destroy(ssess) == SECNET_OK);
    secnet_connection_close(client);
    secnet_connection_close(server);
    {
        secnet_peer_info_t pinfo;
        assert(secnet_peer_get_info(cpeer, &pinfo) == SECNET_OK);
        assert(pinfo.state == SECNET_PEER_DISCONNECTED);
        assert(pinfo.authenticated == 0);
        assert(secnet_peer_get_connection(cpeer) == NULL);
    }

    /* Reconnect: new connection pair, same peers get fresh sessions. */
    assert(secnet_connect(ctx, &ep, 2000, &client) == SECNET_OK);
    assert(secnet_listener_accept(listener, 2000, &server) == SECNET_OK);
    assert(secnet_peer_set_connection(cpeer, client) == SECNET_OK);
    assert(secnet_peer_set_connection(speer, server) == SECNET_OK);
    assert(secnet_session_create(ctx, cpeer, &csess) == SECNET_OK);
    assert(secnet_session_create(ctx, speer, &ssess) == SECNET_OK);
    {
        cbres_t c2 = {0}, s2 = {0};
        assert(secnet_session_establish(csess, 2000, on_io, &c2, &op) == SECNET_OK);
        assert(secnet_session_establish(ssess, 2000, on_io, &s2, &op) == SECNET_OK);
        for (int i = 0; i < 500 && (c2.calls == 0 || s2.calls == 0); i++) {
            secnet_context_poll(ctx, 10);
            sleep_ms(1);
        }
        assert(c2.calls == 1 && c2.status == SECNET_OK);
        assert(s2.calls == 1 && s2.status == SECNET_OK);
        assert(secnet_session_get_state(csess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);
        assert(secnet_session_get_state(ssess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);
    }
    /* Closing the connection transitions a still-established session to CLOSED. */
    secnet_connection_close(client);
    secnet_connection_close(server);
    assert(secnet_session_get_state(csess) == (secnet_status_t)SECNET_SESSION_CLOSED);
    assert(secnet_session_get_state(ssess) == (secnet_status_t)SECNET_SESSION_CLOSED);
    assert(secnet_session_destroy(csess) == SECNET_OK);
    assert(secnet_session_destroy(ssess) == SECNET_OK);
    assert(secnet_peer_destroy(cpeer) == SECNET_OK);
    assert(secnet_peer_destroy(speer) == SECNET_OK);
    secnet_tls_context_destroy(cctx);
    secnet_tls_context_destroy(sctx);
    secnet_listener_close(listener);
    secnet_destroy(ctx);
    printf("Session close lifecycle OK\n");
    return 0;
}
