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
    secnet_listener_t *listener;
    secnet_endpoint_t ep;
    secnet_connection_t *client = NULL, *server = NULL;
    secnet_peer_t *cpeer = NULL, *speer = NULL;
    secnet_session_t *csess = NULL, *ssess = NULL;
    secnet_tls_context_t *cctx = NULL, *sctx = NULL;
    secnet_tls_config_t tc;
    secnet_operation_t *op = NULL;
    char ca[512], cert[512], key[512];
    uint16_t port;
    char payload[16384];
    int failed = 0;

    memset(payload, 'x', sizeof(payload));
    snprintf(ca, sizeof(ca), "%s/ca.pem", cert_dir);
    snprintf(cert, sizeof(cert), "%s/server.pem", cert_dir);
    snprintf(key, sizeof(key), "%s/server.key", cert_dir);

    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);

    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    listener = NULL;
    for (port = 49900; port < 50000; port++) {
        ep.port = (uint16_t)port;
        if (secnet_listen(ctx, &ep, 8, &listener) == SECNET_OK) {
            break;
        }
    }
    assert(listener != NULL);
    assert(secnet_connect(ctx, &ep, 2000, &client) == SECNET_OK);
    assert(secnet_listener_accept(listener, 2000, &server) == SECNET_OK);

    secnet_tls_config_init(&tc);
    tc.mode = SECNET_TLS_CLIENT;
    tc.ca_file = ca;
    assert(secnet_tls_context_create(&tc, &cctx) == SECNET_OK);
    secnet_tls_config_init(&tc);
    tc.mode = SECNET_TLS_SERVER;
    tc.cert_file = cert;
    tc.key_file = key;
    assert(secnet_tls_context_create(&tc, &sctx) == SECNET_OK);

    assert(secnet_peer_create(ctx, &ep, &cpeer) == SECNET_OK);
    assert(secnet_peer_set_connection(cpeer, client) == SECNET_OK);
    assert(secnet_peer_set_tls_context(cpeer, cctx) == SECNET_OK);
    assert(secnet_peer_create(ctx, &ep, &speer) == SECNET_OK);
    assert(secnet_peer_set_connection(speer, server) == SECNET_OK);
    assert(secnet_peer_set_tls_context(speer, sctx) == SECNET_OK);
    assert(secnet_session_create(ctx, cpeer, &csess) == SECNET_OK);
    assert(secnet_session_create(ctx, speer, &ssess) == SECNET_OK);
    assert(secnet_session_establish(csess, 2000, on_io, NULL, &op) == SECNET_OK);
    assert(secnet_session_establish(ssess, 2000, on_io, NULL, &op) == SECNET_OK);
    for (int i = 0; i < 500 && g_calls < 2; i++) {
        secnet_context_poll(ctx, 10);
        sleep_ms(1);
    }
    assert(secnet_session_get_state(csess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);
    assert(secnet_session_get_state(ssess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);

    /* Abruptly destroy the server side (closes socket), then keep writing TLS.
     * Must return an error to the caller, never terminate the process via SIGPIPE. */
    secnet_session_destroy(ssess);
    secnet_connection_close(server);
    assert(secnet_peer_destroy(speer) == SECNET_OK);
    secnet_tls_context_destroy(sctx);

    for (int i = 0; i < 200 && !failed; i++) {
        size_t sent = 0;
        secnet_status_t st = secnet_connection_send(client, payload, sizeof(payload),
                                                    200, &sent);
        if (st != SECNET_OK && st != SECNET_ERR_AGAIN) {
            failed = 1;
        }
    }
    assert(failed == 1);

    secnet_session_destroy(csess);
    secnet_connection_close(client);
    secnet_peer_destroy(cpeer);
    secnet_tls_context_destroy(cctx);
    secnet_listener_close(listener);
    secnet_destroy(ctx);
    printf("SIGPIPE guard OK\n");
    return 0;
}
