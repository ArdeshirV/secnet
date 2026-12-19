#define _POSIX_C_SOURCE 200809L
#include "secnet/secnet.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *g_cert_dir = "tests/certs/";
static char g_cert_path_buf[512];
static const char *cert_file(const char *name) {
    snprintf(g_cert_path_buf, sizeof(g_cert_path_buf), "%s/%s", g_cert_dir, name);
    return g_cert_path_buf;
}

typedef struct cb_ctx {
    int calls;
    secnet_status_t status;
    size_t transferred;
    secnet_connection_t *close_conn;
    int did_close;
} cb_ctx_t;

static void sleep_ms(unsigned ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    nanosleep(&ts, NULL);
}

static void on_io(void *ud, secnet_status_t st, size_t n) {
    cb_ctx_t *c = (cb_ctx_t *)ud;
    c->calls++;
    c->status = st;
    c->transferred = n;
    if (c->close_conn != NULL) {
        secnet_connection_t *conn = c->close_conn;
        c->close_conn = NULL;
        c->did_close = 1;
        secnet_connection_close(conn);
    }
}

static secnet_listener_t *open_listener(secnet_context_t *ctx, uint16_t *port_out) {
    secnet_endpoint_t ep;
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    for (uint32_t p = 44000; p < 44100; p++) {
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

static secnet_tls_context_t *make_client_ctx(const char *ca) {
    secnet_tls_config_t c;
    secnet_tls_context_t *t = NULL;
    char ca_path[512];
    secnet_tls_config_init(&c);
    c.mode = SECNET_TLS_CLIENT;
    if (ca != NULL) {
        c.ca_file = cert_file(ca);
        (void)ca_path;
    }
    assert(secnet_tls_context_create(&c, &t) == SECNET_OK);
    return t;
}

static secnet_tls_context_t *make_server_ctx(const char *cert, const char *key,
                                             secnet_status_t expect) {
    secnet_tls_config_t c;
    secnet_tls_context_t *t = NULL;
    char cert_path[512];
    char key_path[512];
    secnet_tls_config_init(&c);
    c.mode = SECNET_TLS_SERVER;
    snprintf(cert_path, sizeof(cert_path), "%s/%s", g_cert_dir, cert);
    snprintf(key_path, sizeof(key_path), "%s/%s", g_cert_dir, key);
    c.cert_file = cert_path;
    c.key_file = key_path;
    assert(secnet_tls_context_create(&c, &t) == expect);
    return t;
}

static void run_handshake(secnet_context_t *ctx, secnet_connection_t *client,
                          secnet_connection_t *server,
                          secnet_tls_context_t *cctx, secnet_tls_context_t *sctx,
                          const char *sni, cb_ctx_t *cc, cb_ctx_t *sc) {
    secnet_operation_t *opc = NULL;
    secnet_operation_t *ops = NULL;
    assert(secnet_connection_start_tls(client, cctx, sni, 2000, on_io, cc, &opc) == SECNET_OK);
    assert(secnet_connection_start_tls(server, sctx, NULL, 2000, on_io, sc, &ops) == SECNET_OK);
    for (int i = 0; i < 200 && (cc->calls == 0 || sc->calls == 0); i++) {
        secnet_context_poll(ctx, 0);
        sleep_ms(2);
    }
}

static void test_tls13_handshake_io(secnet_context_t *ctx, secnet_listener_t *l,
                                    uint16_t port, secnet_tls_context_t *sctx,
                                    secnet_tls_context_t *cctx) {
    secnet_connection_t *client = NULL;
    secnet_connection_t *server = NULL;
    secnet_operation_t *op = NULL;
    cb_ctx_t cc = {0};
    cb_ctx_t sc = {0};
    uint8_t out[64];
    size_t n = 0;
    char long_payload[4096];
    secnet_frame_header_t hdr;
    uint32_t plen = 0;
    size_t flen = 0;

    make_pair(ctx, l, port, &client, &server);
    run_handshake(ctx, client, server, cctx, sctx, "localhost", &cc, &sc);
    assert(cc.calls == 1 && cc.status == SECNET_OK);
    assert(sc.calls == 1 && sc.status == SECNET_OK);
    assert(secnet_connection_tls_established(client));
    assert(secnet_connection_tls_established(server));

    /* Encrypted sync data */
    assert(secnet_connection_send(client, "hello-tls", 9, 2000, &n) == SECNET_OK);
    assert(n == 9);
    assert(secnet_connection_recv(server, out, sizeof(out), 2000, &n) == SECNET_OK);
    assert(n == 9 && memcmp(out, "hello-tls", 9) == 0);

    /* Framed I/O over TLS, multiple frames */
    assert(secnet_connection_send_frame(client, 7, "frame1", 6, 2000, &flen) == SECNET_OK);
    assert(secnet_connection_send_frame(client, 8, "frame22", 7, 2000, &flen) == SECNET_OK);
    assert(secnet_connection_recv_frame(server, out, sizeof(out), 2000, &hdr, &plen) == SECNET_OK);
    assert(hdr.flags == 7 && plen == 6 && memcmp(out, "frame1", 6) == 0);
    assert(secnet_connection_recv_frame(server, out, sizeof(out), 2000, &hdr, &plen) == SECNET_OK);
    assert(hdr.flags == 8 && plen == 7 && memcmp(out, "frame22", 7) == 0);

    /* Large payload within limit (64 KiB) */
    for (size_t i = 0; i < sizeof(long_payload); i++) {
        long_payload[i] = (char)(i * 31u + 7u);
    }
    assert(secnet_connection_send(client, long_payload, sizeof(long_payload), 2000, &n) == SECNET_OK);
    {
        uint8_t big[8192];
        size_t total = 0;
        while (total < sizeof(long_payload)) {
            size_t got = 0;
            size_t want = sizeof(long_payload) - total;
            if (want > sizeof(big)) want = sizeof(big);
            assert(secnet_connection_recv(server, big, want, 2000, &got) == SECNET_OK);
            assert(got > 0);
            assert(memcmp(big, long_payload + total, got) == 0);
            total += got;
        }
    }

    /* Async TLS write */
    {
        cb_ctx_t ac = {0};
        secnet_operation_t *aop = NULL;
        char *buf = malloc(16);
        memcpy(buf, "async-tls", 9);
        assert(secnet_connection_send_async(client, buf, 9, 2000, on_io, &ac, &aop) == SECNET_OK);
        free(buf);
        for (int i = 0; i < 200 && ac.calls == 0; i++) {
            secnet_context_poll(ctx, 0);
            sleep_ms(2);
        }
        assert(ac.calls == 1 && ac.status == SECNET_OK && ac.transferred == 9);
        assert(secnet_connection_recv(server, out, sizeof(out), 2000, &n) == SECNET_OK);
        assert(n == 9 && memcmp(out, "async-tls", 9) == 0);
    }

    /* Graceful shutdown */
    {
        cb_ctx_t scb = {0};
        cb_ctx_t srvcb = {0};
        secnet_operation_t *sop = NULL;
        secnet_operation_t *srvop = NULL;
        assert(secnet_connection_shutdown_tls(client, 2000, on_io, &scb, &sop) == SECNET_OK);
        assert(secnet_connection_shutdown_tls(server, 2000, on_io, &srvcb, &srvop) == SECNET_OK);
        for (int i = 0; i < 500 && (scb.calls == 0 || srvcb.calls == 0); i++) {
            secnet_context_poll(ctx, 0);
            sleep_ms(2);
        }
        assert(scb.calls == 1 && srvcb.calls == 1);
        assert(scb.status == SECNET_OK && srvcb.status == SECNET_OK);
    }
    (void)op;
    secnet_connection_close(client);
    secnet_connection_close(server);
}

static void test_timeouts_and_multi(secnet_context_t *ctx, secnet_listener_t *l,
                                    uint16_t port, secnet_tls_context_t *sctx,
                                    secnet_tls_context_t *cctx) {
    /* Handshake timeout: client handshakes while peer does not participate. */
    {
        secnet_connection_t *client = NULL, *server = NULL;
        cb_ctx_t cc = {0};
        secnet_operation_t *op = NULL;
        make_pair(ctx, l, port, &client, &server);
        assert(secnet_connection_start_tls(client, cctx, "localhost", 50, on_io, &cc, &op) == SECNET_OK);
        for (int i = 0; i < 500 && cc.calls == 0; i++) {
            secnet_context_poll(ctx, 10);
        }
        assert(cc.calls == 1 && cc.status == SECNET_ERR_TIMEOUT);
        assert(secnet_connection_state(client) == SECNET_CONN_FAILED);
        assert(!secnet_connection_tls_established(client));
        secnet_connection_close(client);
        secnet_connection_close(server);
    }

    /* Read timeout and TLS shutdown timeout. */
    {
        secnet_connection_t *client = NULL, *server = NULL;
        cb_ctx_t cc = {0}, sc = {0};
        uint8_t buf[16];
        size_t n = 0;
        make_pair(ctx, l, port, &client, &server);
        run_handshake(ctx, client, server, cctx, sctx, "localhost", &cc, &sc);
        assert(cc.status == SECNET_OK && sc.status == SECNET_OK);
        assert(secnet_connection_recv(server, buf, sizeof(buf), 30, &n) == SECNET_ERR_TIMEOUT);
        assert(secnet_connection_state(server) == SECNET_CONN_OPEN);
        {
            cb_ctx_t shb = {0};
            secnet_operation_t *op = NULL;
            assert(secnet_connection_shutdown_tls(client, 50, on_io, &shb, &op) == SECNET_OK);
            for (int i = 0; i < 500 && shb.calls == 0; i++) {
                secnet_context_poll(ctx, 10);
            }
            assert(shb.calls == 1 && shb.status == SECNET_ERR_TIMEOUT);
        }
        secnet_connection_close(client);
        secnet_connection_close(server);
    }

    /* Multiple simultaneous TLS connections with data exchange. */
    {
        secnet_connection_t *clients[3] = {NULL, NULL, NULL};
        secnet_connection_t *servers[3] = {NULL, NULL, NULL};
        cb_ctx_t ccb[3], scb[3];
        memset(ccb, 0, sizeof(ccb));
        memset(scb, 0, sizeof(scb));
        for (int i = 0; i < 3; i++) {
            make_pair(ctx, l, port, &clients[i], &servers[i]);
            {
                secnet_operation_t *op = NULL;
                assert(secnet_connection_start_tls(clients[i], cctx, "localhost", 2000, on_io, &ccb[i], &op) == SECNET_OK);
            }
            {
                secnet_operation_t *op = NULL;
                assert(secnet_connection_start_tls(servers[i], sctx, NULL, 2000, on_io, &scb[i], &op) == SECNET_OK);
            }
        }
        for (int k = 0; k < 1000; k++) {
            int done = 1;
            for (int i = 0; i < 3; i++) {
                if (ccb[i].calls == 0 || scb[i].calls == 0) done = 0;
            }
            if (done) break;
            secnet_context_poll(ctx, 2);
        }
        for (int i = 0; i < 3; i++) {
            char msg[16];
            uint8_t got[16];
            size_t n = 0;
            cb_ctx_t ac = {0};
            secnet_operation_t *aop = NULL;
            char *copy;
            assert(ccb[i].calls == 1 && ccb[i].status == SECNET_OK);
            assert(scb[i].calls == 1 && scb[i].status == SECNET_OK);
            snprintf(msg, sizeof(msg), "msg-%d", i);
            copy = malloc(strlen(msg) + 1);
            strcpy(copy, msg);
            assert(secnet_connection_send_async(clients[i], copy, strlen(msg), 2000, on_io, &ac, &aop) == SECNET_OK);
            free(copy);
            for (int k = 0; k < 200 && ac.calls == 0; k++) {
                secnet_context_poll(ctx, 2);
            }
            assert(ac.calls == 1 && ac.status == SECNET_OK);
            assert(secnet_connection_recv(servers[i], got, sizeof(got), 2000, &n) == SECNET_OK);
            assert(n == strlen(msg) && memcmp(got, msg, n) == 0);
            secnet_connection_close(clients[i]);
            secnet_connection_close(servers[i]);
        }
    }

    /* Invalid handles. */
    assert(secnet_connection_start_tls(NULL, cctx, "localhost", 100, on_io, NULL, NULL) == SECNET_ERR_INVALID_ARGUMENT);
    assert(secnet_connection_shutdown_tls(NULL, 100, on_io, NULL, NULL) == SECNET_ERR_INVALID_ARGUMENT);
    assert(secnet_connection_tls_established(NULL) == 0);
    secnet_tls_context_destroy(NULL);
    assert(secnet_tls_context_create(NULL, NULL) == SECNET_ERR_INVALID_ARGUMENT);
    {
        secnet_tls_context_t *x = NULL;
        secnet_tls_config_t c;
        char xpath[512];
        secnet_tls_config_init(&c);
        c.mode = SECNET_TLS_CLIENT;
        snprintf(xpath, sizeof(xpath), "%s/ca.pem", g_cert_dir);
        c.ca_file = xpath;
        assert(secnet_tls_context_create(&c, &x) == SECNET_OK);
        {
            secnet_connection_t *client = NULL, *server = NULL;
            cb_ctx_t cc = {0}, sc = {0};
            secnet_operation_t *op = NULL;
            make_pair(ctx, l, port, &client, &server);
            assert(secnet_connection_start_tls(client, NULL, "localhost", 100, on_io, &cc, &op) == SECNET_ERR_INVALID_ARGUMENT);
            assert(secnet_connection_shutdown_tls(client, 100, on_io, &cc, &op) == SECNET_ERR_INVALID_STATE);
            secnet_connection_close(client);
            secnet_connection_close(server);
            (void)sc;
        }
        secnet_tls_context_destroy(x);
    }
}

static void test_negative_certs(secnet_context_t *ctx, secnet_listener_t *l, uint16_t port) {
    secnet_tls_context_t *sctx = make_server_ctx("server.pem", "server.key", SECNET_OK);
    secnet_tls_context_t *cctx;
    secnet_tls_config_t cfg;
    char path_a[512], path_b[512];

    /* Self-signed server cert without trust */
    cctx = make_client_ctx("ca.pem");
    {
        secnet_tls_config_t sc;
        secnet_tls_context_t *self = NULL;
        secnet_connection_t *client = NULL, *server = NULL;
        cb_ctx_t cc = {0}, sc_cb = {0};
        secnet_tls_config_init(&sc);
        sc.mode = SECNET_TLS_SERVER;
        snprintf(path_a, sizeof(path_a), "%s/selfsigned.pem", g_cert_dir);
        snprintf(path_b, sizeof(path_b), "%s/selfsigned.key", g_cert_dir);
        sc.cert_file = path_a;
        sc.key_file = path_b;
        assert(secnet_tls_context_create(&sc, &self) == SECNET_OK);
        make_pair(ctx, l, port, &client, &server);
        run_handshake(ctx, client, server, cctx, self, "localhost", &cc, &sc_cb);
        assert(cc.calls == 1 && cc.status == SECNET_ERR_AUTH);
        assert(sc_cb.calls == 1 && sc_cb.status != SECNET_OK);
        assert(!secnet_connection_tls_established(client));
        secnet_connection_close(client);
        secnet_connection_close(server);
        secnet_tls_context_destroy(self);
    }

    /* Hostname mismatch (SAN other.example vs localhost) */
    {
        secnet_tls_context_t *wrong = make_server_ctx("wronghost.pem", "wronghost.key", SECNET_OK);
        secnet_connection_t *client = NULL, *server = NULL;
        cb_ctx_t cc = {0}, sc_cb = {0};
        make_pair(ctx, l, port, &client, &server);
        run_handshake(ctx, client, server, cctx, wrong, "localhost", &cc, &sc_cb);
        assert(cc.calls == 1 && cc.status == SECNET_ERR_AUTH);
        secnet_connection_close(client);
        secnet_connection_close(server);
        secnet_tls_context_destroy(wrong);
    }

    /* IP SAN mismatch: trust wronghost cert but verify 127.0.0.1 -> wronghost has only DNS SAN */
    {
        secnet_tls_context_t *ipctx = NULL;
        secnet_connection_t *client = NULL, *server = NULL;
        cb_ctx_t cc = {0}, sc_cb = {0};
        secnet_tls_config_init(&cfg);
        cfg.mode = SECNET_TLS_CLIENT;
        snprintf(path_a, sizeof(path_a), "%s/ca.pem", g_cert_dir);
        cfg.ca_file = path_a;
        assert(secnet_tls_context_create(&cfg, &ipctx) == SECNET_OK);
        make_pair(ctx, l, port, &client, &server);
        run_handshake(ctx, client, server, ipctx, sctx, "127.0.0.1", &cc, &sc_cb);
        assert(cc.calls == 1 && cc.status == SECNET_OK);
        assert(secnet_connection_tls_established(client));
        assert(sc_cb.calls == 1 && sc_cb.status == SECNET_OK);
        secnet_connection_close(client);
        secnet_connection_close(server);
        secnet_tls_context_destroy(ipctx);
    }

    /* IP SAN mismatch with cert that only has DNS SAN */
    {
        secnet_tls_context_t *wrong = make_server_ctx("wronghost.pem", "wronghost.key", SECNET_OK);
        secnet_connection_t *client = NULL, *server = NULL;
        cb_ctx_t cc = {0}, sc_cb = {0};
        make_pair(ctx, l, port, &client, &server);
        run_handshake(ctx, client, server, cctx, wrong, "127.0.0.2", &cc, &sc_cb);
        assert(cc.calls == 1 && cc.status == SECNET_ERR_AUTH);
        secnet_connection_close(client);
        secnet_connection_close(server);
        secnet_tls_context_destroy(wrong);
    }

    /* Expired certificate */
    {
        secnet_tls_context_t *exp = make_server_ctx("expired.pem", "expired.key", SECNET_OK);
        secnet_connection_t *client = NULL, *server = NULL;
        cb_ctx_t cc = {0}, sc_cb = {0};
        make_pair(ctx, l, port, &client, &server);
        run_handshake(ctx, client, server, cctx, exp, "localhost", &cc, &sc_cb);
        assert(cc.calls == 1 && cc.status == SECNET_ERR_AUTH);
        secnet_connection_close(client);
        secnet_connection_close(server);
        secnet_tls_context_destroy(exp);
    }

    /* Untrusted CA: client trusts wrong ca? use system default trust store (no ca file) */
    {
        secnet_tls_context_t *sys = NULL;
        secnet_connection_t *client = NULL, *server = NULL;
        cb_ctx_t cc = {0}, sc_cb = {0};
        secnet_tls_config_init(&cfg);
        cfg.mode = SECNET_TLS_CLIENT;
        assert(secnet_tls_context_create(&cfg, &sys) == SECNET_OK);
        make_pair(ctx, l, port, &client, &server);
        run_handshake(ctx, client, server, sys, sctx, "localhost", &cc, &sc_cb);
        assert(cc.calls == 1 && cc.status == SECNET_ERR_AUTH);
        secnet_connection_close(client);
        secnet_connection_close(server);
        secnet_tls_context_destroy(sys);
    }

    /* Invalid configs */
    {
        secnet_tls_context_t *bad = NULL;
        secnet_tls_config_init(&cfg);
        cfg.mode = SECNET_TLS_SERVER;
        assert(secnet_tls_context_create(&cfg, &bad) == SECNET_ERR_INVALID_ARGUMENT);
        assert(bad == NULL);
        cfg.mode = (secnet_tls_mode_t)99;
        assert(secnet_tls_context_create(&cfg, &bad) == SECNET_ERR_INVALID_ARGUMENT);
        secnet_tls_config_init(&cfg);
        cfg.mode = SECNET_TLS_SERVER;
        snprintf(path_a, sizeof(path_a), "%s/missing.pem", g_cert_dir);
        snprintf(path_b, sizeof(path_b), "%s/missing.key", g_cert_dir);
        cfg.cert_file = path_a;
        cfg.key_file = path_b;
        assert(secnet_tls_context_create(&cfg, &bad) == SECNET_ERR_AUTH);
        secnet_tls_config_init(&cfg);
        cfg.mode = SECNET_TLS_CLIENT;
        snprintf(path_a, sizeof(path_a), "%s/missing-ca.pem", g_cert_dir);
        cfg.ca_file = path_a;
        assert(secnet_tls_context_create(&cfg, &bad) == SECNET_ERR_NOT_FOUND);
        /* cert/key mismatch */
        secnet_tls_config_init(&cfg);
        cfg.mode = SECNET_TLS_SERVER;
        snprintf(path_a, sizeof(path_a), "%s/server.pem", g_cert_dir);
        snprintf(path_b, sizeof(path_b), "%s/wronghost.key", g_cert_dir);
        cfg.cert_file = path_a;
        cfg.key_file = path_b;
        assert(secnet_tls_context_create(&cfg, &bad) == SECNET_ERR_AUTH);
        secnet_tls_config_init(&cfg);
        assert(secnet_tls_context_create(&cfg, &bad) == SECNET_ERR_INVALID_ARGUMENT);
        assert(secnet_tls_context_create(NULL, &bad) == SECNET_ERR_INVALID_ARGUMENT);
    }

    /* handshake cancel + close during handshake */
    {
        secnet_connection_t *client = NULL, *server = NULL;
        cb_ctx_t cc = {0}, sc_cb = {0};
        secnet_operation_t *op = NULL;
        make_pair(ctx, l, port, &client, &server);
        assert(secnet_connection_start_tls(client, cctx, "localhost", 2000, on_io, &cc, &op) == SECNET_OK);
        assert(secnet_connection_start_tls(server, sctx, NULL, 2000, on_io, &sc_cb, NULL) == SECNET_ERR_INVALID_ARGUMENT);
        secnet_operation_cancel(op);
        assert(cc.calls == 1 && cc.status == SECNET_ERR_CANCELLED);
        secnet_connection_close(client);
        secnet_connection_close(server);
    }

    /* handshake close during handshake via callback */
    {
        secnet_connection_t *client = NULL, *server = NULL;
        cb_ctx_t cc = {0};
        secnet_operation_t *op = NULL;
        make_pair(ctx, l, port, &client, &server);
        cc.close_conn = client;
        assert(secnet_connection_start_tls(client, cctx, "localhost", 2000, on_io, &cc, &op) == SECNET_OK);
        /* poll to complete/fail handshake - closing inside callback must be safe */
        for (int i = 0; i < 100 && cc.calls == 0; i++) {
            secnet_context_poll(ctx, 0);
            sleep_ms(1);
        }
        /* no assertion on outcome; ensure no crash */
        if (!cc.did_close) {
            secnet_connection_close(client);
        }
        secnet_connection_close(server);
    }
    (void)cctx;
    secnet_tls_context_destroy(cctx);
    secnet_tls_context_destroy(sctx);
}

int main(int argc, char **argv) {
    secnet_config_t cfg;
    if (argc > 1) {
        g_cert_dir = argv[1];
    }
    secnet_context_t *ctx = NULL;
    secnet_listener_t *listener;
    uint16_t port = 0;

    secnet_config_init(&cfg);
    cfg.max_connections = 16;
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    listener = open_listener(ctx, &port);
    assert(listener != NULL);

    {
        secnet_tls_config_t c;
        secnet_tls_context_t *sctx = NULL;
        secnet_tls_context_t *cctx = NULL;
        char ca[512];
        char server_cert[512];
        char server_key[512];
        secnet_tls_config_init(&c);
        c.mode = SECNET_TLS_SERVER;
        snprintf(server_cert, sizeof(server_cert), "%s/server.pem", g_cert_dir);
        snprintf(server_key, sizeof(server_key), "%s/server.key", g_cert_dir);
        c.cert_file = server_cert;
        c.key_file = server_key;
        assert(secnet_tls_context_create(&c, &sctx) == SECNET_OK);
        secnet_tls_config_init(&c);
        c.mode = SECNET_TLS_CLIENT;
        snprintf(ca, sizeof(ca), "%s/ca.pem", g_cert_dir);
        c.ca_file = ca;
        assert(secnet_tls_context_create(&c, &cctx) == SECNET_OK);

        test_tls13_handshake_io(ctx, listener, port, sctx, cctx);
        test_timeouts_and_multi(ctx, listener, port, sctx, cctx);
        test_negative_certs(ctx, listener, port);

        secnet_tls_context_destroy(sctx);
        secnet_tls_context_destroy(cctx);
    }

    secnet_listener_close(listener);
    secnet_destroy(ctx);
    printf("tls tests passed\n");
    return 0;
}
