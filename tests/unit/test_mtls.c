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
    for (uint32_t p = 49000; p < 49100; p++) {
        secnet_listener_t *l = NULL;
        ep.port = (uint16_t)p;
        if (secnet_listen(ctx, &ep, 8, &l) == SECNET_OK) {
            *port_out = (uint16_t)p;
            return l;
        }
    }
    return NULL;
}

static void make_pair(secnet_context_t *ctx, secnet_listener_t *l, uint16_t port,
                      secnet_connection_t **client, secnet_connection_t **server) {
    secnet_endpoint_t ep;
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    ep.port = port;
    assert(secnet_connect(ctx, &ep, 2000, client) == SECNET_OK);
    assert(secnet_listener_accept(l, 2000, server) == SECNET_OK);
}

static void run_handshake(secnet_context_t *ctx, secnet_connection_t *client,
                          secnet_connection_t *server,
                          secnet_tls_context_t *cctx, secnet_tls_context_t *sctx,
                          cbres_t *cc, cbres_t *sc) {
    secnet_operation_t *opc = NULL;
    secnet_operation_t *ops = NULL;
    memset(cc, 0, sizeof(*cc));
    memset(sc, 0, sizeof(*sc));
    assert(secnet_connection_start_tls(client, cctx, "localhost", 2000,
                                       on_io, cc, &opc) == SECNET_OK);
    assert(secnet_connection_start_tls(server, sctx, NULL, 2000,
                                       on_io, sc, &ops) == SECNET_OK);
    for (int i = 0; i < 1000 && (cc->calls == 0 || sc->calls == 0); i++) {
        secnet_context_poll(ctx, 2);
        sleep_ms(1);
    }
}

static void make_client_ctx(const char *ca, const char *cert, const char *key,
                            const char *pin, secnet_tls_context_t **out) {
    secnet_tls_config_t tc;
    secnet_tls_config_init(&tc);
    tc.mode = SECNET_TLS_CLIENT;
    tc.ca_file = ca;
    tc.cert_file = cert;
    tc.key_file = key;
    tc.pinned_fingerprint = pin;
    assert(secnet_tls_context_create(&tc, out) == SECNET_OK);
}

static void make_server_ctx(const char *cert, const char *key, const char *ca,
                            int require_client, secnet_tls_context_t **out) {
    secnet_tls_config_t tc;
    secnet_tls_config_init(&tc);
    tc.mode = SECNET_TLS_SERVER;
    tc.cert_file = cert;
    tc.key_file = key;
    tc.ca_file = ca;
    tc.require_client_cert = require_client;
    assert(secnet_tls_context_create(&tc, out) == SECNET_OK);
}

int main(int argc, char **argv) {
    const char *cert_dir = argc > 1 ? argv[1] : "tests/certs";
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_listener_t *listener;
    secnet_connection_t *client = NULL;
    secnet_connection_t *server = NULL;
    secnet_tls_context_t *cctx = NULL;
    secnet_tls_context_t *sctx = NULL;
    secnet_tls_config_t tc;
    char ca[512], cert[512], key[512], ccert[512], ckey[512];
    uint16_t port = 0;
    cbres_t cc, sc;
    char fp[128];
    char pin_good[65];
    char pin_bad[65];

    snprintf(ca, sizeof(ca), "%s/ca.pem", cert_dir);
    snprintf(cert, sizeof(cert), "%s/server.pem", cert_dir);
    snprintf(key, sizeof(key), "%s/server.key", cert_dir);
    snprintf(ccert, sizeof(ccert), "%s/client.pem", cert_dir);
    snprintf(ckey, sizeof(ckey), "%s/client.key", cert_dir);

    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    listener = open_listener(ctx, &port);
    assert(listener != NULL);

    /* 1. mTLS with valid client certificate succeeds */
    make_client_ctx(ca, ccert, ckey, NULL, &cctx);
    make_server_ctx(cert, key, ca, 1, &sctx);
    make_pair(ctx, listener, port, &client, &server);
    run_handshake(ctx, client, server, cctx, sctx, &cc, &sc);
    assert(cc.calls == 1 && cc.status == SECNET_OK);
    assert(sc.calls == 1 && sc.status == SECNET_OK);
    assert(secnet_connection_tls_peer_fingerprint(client, fp, sizeof(fp)) == SECNET_OK);
    assert(strlen(fp) == 64);
    memcpy(pin_good, fp, 64);
    pin_good[64] = '\0';
    assert(secnet_connection_tls_peer_fingerprint(server, fp, sizeof(fp)) == SECNET_OK);
    assert(strlen(fp) == 64);
    {
        char short_buf[4];
        assert(secnet_connection_tls_peer_fingerprint(client, short_buf,
                                                     sizeof(short_buf)) == SECNET_ERR_LIMIT);
    }
    secnet_connection_close(client);
    secnet_connection_close(server);
    secnet_tls_context_destroy(cctx);
    secnet_tls_context_destroy(sctx);

    /* 2. Pinned fingerprint: match succeeds, mismatch fails with AUTH */
    pin_bad[0] = (pin_good[0] == '0') ? '1' : '0';
    memcpy(pin_bad + 1, pin_good + 1, 64);
    make_client_ctx(ca, ccert, ckey, pin_good, &cctx);
    make_server_ctx(cert, key, ca, 1, &sctx);
    make_pair(ctx, listener, port, &client, &server);
    run_handshake(ctx, client, server, cctx, sctx, &cc, &sc);
    assert(cc.calls == 1 && cc.status == SECNET_OK);
    assert(sc.calls == 1 && sc.status == SECNET_OK);
    secnet_connection_close(client);
    secnet_connection_close(server);
    secnet_tls_context_destroy(cctx);
    secnet_tls_context_destroy(sctx);

    make_client_ctx(ca, ccert, ckey, pin_bad, &cctx);
    make_server_ctx(cert, key, ca, 1, &sctx);
    make_pair(ctx, listener, port, &client, &server);
    run_handshake(ctx, client, server, cctx, sctx, &cc, &sc);
    assert(cc.calls == 1 && cc.status == SECNET_ERR_AUTH);
    secnet_connection_close(client);
    secnet_connection_close(server);
    secnet_tls_context_destroy(cctx);
    secnet_tls_context_destroy(sctx);

    /* 3. Server requires client cert but client presents none: handshake fails */
    make_client_ctx(ca, NULL, NULL, NULL, &cctx);
    make_server_ctx(cert, key, ca, 1, &sctx);
    make_pair(ctx, listener, port, &client, &server);
    run_handshake(ctx, client, server, cctx, sctx, &cc, &sc);
    assert(cc.calls == 1);
    assert(sc.calls == 1 && sc.status != SECNET_OK);
    secnet_connection_close(client);
    secnet_connection_close(server);
    secnet_tls_context_destroy(cctx);
    secnet_tls_context_destroy(sctx);

    /* 4. Server without require_client_cert keeps working with plain client */
    make_client_ctx(ca, NULL, NULL, NULL, &cctx);
    make_server_ctx(cert, key, NULL, 0, &sctx);
    make_pair(ctx, listener, port, &client, &server);
    run_handshake(ctx, client, server, cctx, sctx, &cc, &sc);
    assert(cc.calls == 1 && cc.status == SECNET_OK);
    assert(sc.calls == 1 && sc.status == SECNET_OK);
    secnet_connection_close(client);
    secnet_connection_close(server);
    secnet_tls_context_destroy(cctx);
    secnet_tls_context_destroy(sctx);

    /* 5. Invalid pin format and invalid mTLS config rejected */
    secnet_tls_config_init(&tc);
    tc.mode = SECNET_TLS_CLIENT;
    tc.ca_file = ca;
    tc.pinned_fingerprint = "not-a-valid-hex";
    {
        secnet_tls_context_t *bad = NULL;
        assert(secnet_tls_context_create(&tc, &bad) == SECNET_ERR_INVALID_ARGUMENT);
        assert(bad == NULL);
    }
    secnet_tls_config_init(&tc);
    tc.mode = SECNET_TLS_CLIENT;
    tc.ca_file = ca;
    tc.require_client_cert = 1;
    {
        secnet_tls_context_t *bad = NULL;
        assert(secnet_tls_context_create(&tc, &bad) == SECNET_ERR_INVALID_ARGUMENT);
        assert(bad == NULL);
    }
    secnet_tls_config_init(&tc);
    tc.mode = SECNET_TLS_SERVER;
    tc.cert_file = cert;
    tc.key_file = key;
    tc.require_client_cert = 1;
    {
        secnet_tls_context_t *bad = NULL;
        assert(secnet_tls_context_create(&tc, &bad) == SECNET_ERR_INVALID_ARGUMENT);
        assert(bad == NULL);
    }

    secnet_listener_close(listener);
    secnet_destroy(ctx);
    printf("mTLS test OK\n");
    return 0;
}
