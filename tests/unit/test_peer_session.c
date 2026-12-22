#define _POSIX_C_SOURCE 200809L
#include "secnet/secnet.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "test_compat.h"
#ifdef _WIN32
#include <signal.h>
#else
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <signal.h>
#endif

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

static void sig_handler(int sig) {
    fprintf(stderr, "Caught signal %d\n", sig);
    fflush(stderr);
    _exit(1);
}

int main(void) {
    signal(SIGSEGV, sig_handler);
    signal(SIGABRT, sig_handler);
    signal(SIGFPE, sig_handler);
#ifndef _WIN32
    signal(SIGBUS, sig_handler);
#endif
    signal(SIGILL, sig_handler);

    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_listener_t *listener;
    secnet_connection_t *client = NULL;
    secnet_connection_t *server = NULL;
    secnet_peer_t *peer = NULL;
    secnet_session_t *session = NULL;
    secnet_peer_info_t info;
    secnet_operation_t *op = NULL;
    secnet_status_t st;
    uint16_t port = 0;

    printf("Test 1: Peer create/destroy...\n");
    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    listener = open_listener(ctx, &port);
    assert(listener != NULL);

    secnet_endpoint_t ep;
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    ep.port = port;
    assert(secnet_peer_create(ctx, &ep, &peer) == SECNET_OK);
    assert(peer != NULL);
    assert(secnet_peer_get_info(peer, &info) == SECNET_OK);
    assert(strlen(info.peer_id) > 0);
    assert(info.state == SECNET_PEER_DISCONNECTED);
    assert(info.authenticated == 0);
    assert(secnet_peer_destroy(peer) == SECNET_OK);
    printf("  Peer create/destroy OK\n");

    printf("Test 2: Peer with connection...\n");
    make_pair(ctx, listener, port, &client, &server);
    assert(secnet_peer_create(ctx, &ep, &peer) == SECNET_OK);
    assert(secnet_peer_set_connection(peer, client) == SECNET_OK);
    assert(secnet_peer_get_connection(peer) == client);
    assert(secnet_peer_get_info(peer, &info) == SECNET_OK);
    assert(info.state == SECNET_PEER_CONNECTED);
    assert(secnet_peer_set_connection(peer, NULL) == SECNET_OK);
    assert(secnet_peer_get_connection(peer) == NULL);
    assert(secnet_peer_get_info(peer, &info) == SECNET_OK);
    assert(info.state == SECNET_PEER_DISCONNECTED);
    printf("  Peer connection association OK\n");

    printf("Test 3: Session create/destroy...\n");
    assert(secnet_session_create(ctx, peer, &session) == SECNET_OK);
    assert(session != NULL);
    assert(secnet_session_get_state(session) == (secnet_status_t)SECNET_SESSION_IDLE);
    assert(secnet_session_get_peer(session) == peer);
    assert(secnet_session_destroy(session) == SECNET_OK);
    printf("  Session create/destroy OK\n");

    printf("Test 4: Session establish (no TLS context - expect invalid state)...\n");
    make_pair(ctx, listener, port, &client, &server);
    assert(secnet_peer_set_connection(peer, client) == SECNET_OK);
    assert(secnet_session_create(ctx, peer, &session) == SECNET_OK);
    st = secnet_session_establish(session, 1000, dummy_cb, NULL, &op);
    fprintf(stderr, "session_establish returned %d\n", (int)st);
    fflush(stderr);
    assert(st == SECNET_ERR_INVALID_STATE);
    secnet_session_destroy(session);
    printf("  Session establish without TLS correctly fails\n");

    secnet_connection_close(client);
    secnet_connection_close(server);
    secnet_peer_destroy(peer);
    secnet_listener_close(listener);
    secnet_destroy(ctx);

    printf("All peer/session tests passed\n");
    return 0;
}
