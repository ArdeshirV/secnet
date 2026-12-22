#define _POSIX_C_SOURCE 200809L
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

static void dummy_cb(void *ud, secnet_status_t st, size_t n) {
    (void)ud; (void)st; (void)n;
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

static void make_pair(secnet_context_t *ctx, secnet_listener_t *l, uint16_t port,
                      secnet_connection_t **client, secnet_connection_t **server) {
    secnet_endpoint_t ep;
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    ep.port = port;
    assert(secnet_connect(ctx, &ep, 2000, client) == SECNET_OK);
    assert(secnet_listener_accept(l, 2000, server) == SECNET_OK);
}

int main(int argc, char **argv) {
    secnet_config_t cfg;
    const char *cert_dir = argc > 1 ? argv[1] : "tests/certs/";
    secnet_context_t *ctx = NULL;
    secnet_listener_t *listener;
    secnet_connection_t *client = NULL;
    secnet_connection_t *server = NULL;
    uint16_t port = 0;

    printf("Test 1: Destroy context with active listener...\n");
    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    listener = open_listener(ctx, &port);
    assert(listener != NULL);
    secnet_destroy(ctx);
    printf("  Destroyed context with active listener (no crash)\n");

    printf("Test 2: Destroy context with active connections...\n");
    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    listener = open_listener(ctx, &port);
    assert(listener != NULL);
    make_pair(ctx, listener, port, &client, &server);
    assert(client != NULL && server != NULL);
    secnet_destroy(ctx);
    printf("  Destroyed context with active connections (no crash)\n");

    printf("Test 3: TLS context destruction with active connections...\n");
    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    listener = open_listener(ctx, &port);
    assert(listener != NULL);

    secnet_tls_config_t tc;
    secnet_tls_context_t *sctx = NULL;
    secnet_tls_context_t *cctx = NULL;
    char ca[512], scert[512], skey[512];
    secnet_tls_config_init(&tc);
    tc.mode = SECNET_TLS_SERVER;
    snprintf(scert, sizeof(scert), "%s/server.pem", cert_dir);
    snprintf(skey, sizeof(skey), "%s/server.key", cert_dir);
    tc.cert_file = scert;
    tc.key_file = skey;
    assert(secnet_tls_context_create(&tc, &sctx) == SECNET_OK);
    secnet_tls_config_init(&tc);
    tc.mode = SECNET_TLS_CLIENT;
    snprintf(ca, sizeof(ca), "%s/ca.pem", cert_dir);
    tc.ca_file = ca;
    assert(secnet_tls_context_create(&tc, &cctx) == SECNET_OK);

    make_pair(ctx, listener, port, &client, &server);
    {
        secnet_operation_t *op = NULL;
        assert(secnet_connection_start_tls(client, cctx, "localhost", 2000,
                                           dummy_cb, NULL, &op) == SECNET_OK);
    }
    {
        secnet_operation_t *op = NULL;
        assert(secnet_connection_start_tls(server, sctx, NULL, 2000,
                                           dummy_cb, NULL, &op) == SECNET_OK);
    }
    for (int i = 0; i < 100; i++) {
        secnet_context_poll(ctx, 0);
        sleep_ms(10);
    }
    secnet_tls_context_destroy(cctx);
    secnet_tls_context_destroy(sctx);
    secnet_destroy(ctx);
    printf("  Destroyed TLS contexts and main context (no crash)\n");

    printf("All resource cleanup tests passed (no crashes)\n");
    return 0;
}
