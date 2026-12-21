#define _POSIX_C_SOURCE 200809L
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#include <secnet/secnet.h>

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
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

static secnet_listener_t *make_listener(secnet_context_t *ctx, uint16_t *port_out) {
    secnet_endpoint_t ep;
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    for (uint32_t p = 50100; p < 50200; p++) {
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

static void wait_established(secnet_context_t *ctx, secnet_session_t *s) {
    for (int i = 0; i < 1000; i++) {
        if (secnet_session_get_state(s) == (secnet_status_t)SECNET_SESSION_ESTABLISHED) {
            return;
        }
        secnet_context_poll(ctx, 10);
        sleep_ms(1);
    }
    assert(secnet_session_get_state(s) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);
}

/* 1. Basic TCP connection and messaging (no TLS). */
static void demo_tcp_messaging(void) {
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_listener_t *l;
    secnet_endpoint_t ep;
    secnet_connection_t *client = NULL, *server = NULL;
    uint16_t port = 0;
    char rx[64];
    size_t got = 0;

    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    l = make_listener(ctx, &port);
    assert(l != NULL);
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    ep.port = port;
    assert(secnet_connect(ctx, &ep, 2000, &client) == SECNET_OK);
    assert(secnet_listener_accept(l, 2000, &server) == SECNET_OK);
    assert(secnet_connection_send_message(client, "hello", 5, 2000) == SECNET_OK);
    assert(secnet_connection_recv_message(server, rx, sizeof(rx), 2000, &got) == SECNET_OK);
    assert(got == 5 && memcmp(rx, "hello", 5) == 0);
    secnet_connection_close(client);
    secnet_connection_close(server);
    secnet_listener_close(l);
    secnet_destroy(ctx);
    printf("example: TCP messaging OK\n");
}

/* Child helper: connect a TLS session and return it (client side). */
static void child_tls_client(const char *cert_dir, uint16_t port,
                             secnet_context_t **ctx_out, secnet_connection_t **conn_out,
                             secnet_peer_t **peer_out, secnet_session_t **sess_out,
                             secnet_tls_context_t **tls_out) {
    secnet_config_t cfg;
    secnet_endpoint_t ep;
    secnet_operation_t *op = NULL;
    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, ctx_out) == SECNET_OK);
    assert(secnet_start(*ctx_out) == SECNET_OK);
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    ep.port = port;
    assert(secnet_connect(*ctx_out, &ep, 2000, conn_out) == SECNET_OK);
    *tls_out = make_tls(cert_dir, 0);
    assert(secnet_peer_create(*ctx_out, &ep, peer_out) == SECNET_OK);
    assert(secnet_peer_set_connection(*peer_out, *conn_out) == SECNET_OK);
    assert(secnet_peer_set_tls_context(*peer_out, *tls_out) == SECNET_OK);
    assert(secnet_session_create(*ctx_out, *peer_out, sess_out) == SECNET_OK);
    assert(secnet_session_establish(*sess_out, 2000, dummy_cb, NULL, &op) == SECNET_OK);
    wait_established(*ctx_out, *sess_out);
}

static void server_tls_accept(const char *cert_dir, secnet_context_t *ctx,
                              secnet_listener_t *l, uint16_t port,
                              secnet_connection_t **conn_out, secnet_peer_t **peer_out,
                              secnet_session_t **sess_out, secnet_tls_context_t **tls_out) {
    secnet_endpoint_t ep;
    secnet_operation_t *op = NULL;
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    ep.port = port;
    assert(secnet_listener_accept(l, 3000, conn_out) == SECNET_OK);
    *tls_out = make_tls(cert_dir, 1);
    assert(secnet_peer_create(ctx, &ep, peer_out) == SECNET_OK);
    assert(secnet_peer_set_connection(*peer_out, *conn_out) == SECNET_OK);
    assert(secnet_peer_set_tls_context(*peer_out, *tls_out) == SECNET_OK);
    assert(secnet_session_create(ctx, *peer_out, sess_out) == SECNET_OK);
    assert(secnet_session_establish(*sess_out, 3000, dummy_cb, NULL, &op) == SECNET_OK);
    wait_established(ctx, *sess_out);
}

/* 2. LAN discovery: two contexts discovering each other over loopback. */
static void demo_discovery(void) {
    secnet_config_t cfg;
    secnet_context_t *a = NULL, *b = NULL;
    secnet_discovery_t *da = NULL, *db = NULL;
    secnet_discovery_config_t dc;
    secnet_discovered_peer_t peers[4];
    size_t count = 0;
    uint16_t port = 50901;

    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &a) == SECNET_OK);
    assert(secnet_start(a) == SECNET_OK);
    assert(secnet_create(&cfg, &b) == SECNET_OK);
    assert(secnet_start(b) == SECNET_OK);
    secnet_discovery_config_init(&dc);
    dc.discovery_port = port;
    dc.service_port = 5101;
    dc.peer_id = "example-a";
    dc.announce_interval_ms = 50;
    assert(secnet_discovery_start(a, &dc, NULL, NULL, &da) == SECNET_OK);
    dc.service_port = 5102;
    dc.peer_id = "example-b";
    assert(secnet_discovery_start(b, &dc, NULL, NULL, &db) == SECNET_OK);
    for (int i = 0; i < 50; i++) {
        assert(secnet_discovery_announce(da) == SECNET_OK);
        assert(secnet_discovery_poll(da, 10) == SECNET_OK);
        assert(secnet_discovery_poll(db, 10) == SECNET_OK);
        assert(secnet_discovery_get_peers(db, peers, 4, &count) == SECNET_OK);
        if (count > 0) {
            break;
        }
        sleep_ms(5);
    }
    assert(count == 1 && strcmp(peers[0].peer_id, "example-a") == 0);
    secnet_discovery_stop(da);
    secnet_discovery_stop(db);
    secnet_destroy(a);
    secnet_destroy(b);
    printf("example: IPv4 discovery OK\n");
}

/* 3. Blocking file transfer + 5. async transfer with pause/resume. */
static void write_pattern(const char *path, size_t len) {
    FILE *f = fopen(path, "wb");
    unsigned char buf[4096];
    size_t off = 0;
    assert(f != NULL);
    while (off < len) {
        size_t n = len - off > sizeof(buf) ? sizeof(buf) : len - off;
        for (size_t i = 0; i < n; i++) {
            buf[i] = (unsigned char)(((off + i) * 29u + 7u) & 0xffu);
        }
        assert(fwrite(buf, 1, n, f) == n);
        off += n;
    }
    fclose(f);
}

static void demo_file_transfer(const char *cert_dir, int async_mode) {
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_listener_t *l;
    secnet_endpoint_t ep;
    uint16_t port = 0;
    pid_t pid;
    int status = 0;
    char src_dir[] = "/tmp/secnet_feat_src_XXXXXX";
    char dst_dir[] = "/tmp/secnet_feat_dst_XXXXXX";
    char src[512], dst[512];
    const size_t total = 64u * 1024u;

    assert(mkdtemp(src_dir) != NULL);
    assert(mkdtemp(dst_dir) != NULL);
    snprintf(src, sizeof(src), "%s/demo.bin", src_dir);
    snprintf(dst, sizeof(dst), "%s/demo.bin", dst_dir);
    write_pattern(src, total);

    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    l = make_listener(ctx, &port);
    assert(l != NULL);

    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        secnet_context_t *cctx = NULL;
        secnet_connection_t *cconn = NULL;
        secnet_peer_t *cpeer = NULL;
        secnet_session_t *csess = NULL;
        secnet_tls_context_t *ctls = NULL;
        secnet_file_config_t fc;
        secnet_file_transfer_t *ft = NULL;
        child_tls_client(cert_dir, port, &cctx, &cconn, &cpeer, &csess, &ctls);
        secnet_file_config_init(&fc);
        fc.role = SECNET_FILE_SENDER;
        fc.path = src;
        fc.chunk_size = 8192;
        fc.timeout_ms = 3000;
        assert(secnet_file_create(cctx, csess, &fc, &ft) == SECNET_OK);
        if (async_mode) {
            int paused = 0;
            assert(secnet_file_start_async(ft) == SECNET_OK);
            for (int i = 0; i < 5000 &&
                 secnet_file_async_state_of(ft) != SECNET_FILE_ASYNC_COMPLETED; i++) {
                secnet_status_t st = secnet_file_poll_async(ft, 5);
                if (st != SECNET_OK) {
                    break;
                }
                if (!paused && secnet_file_async_state_of(ft) == SECNET_FILE_ASYNC_ACTIVE) {
                    assert(secnet_file_pause_async(ft) == SECNET_OK);
                    assert(secnet_file_poll_async(ft, 5) == SECNET_OK);
                    assert(secnet_file_resume_async(ft) == SECNET_OK);
                    paused = 1;
                }
            }
            assert(secnet_file_async_state_of(ft) == SECNET_FILE_ASYNC_COMPLETED);
        } else {
            assert(secnet_file_run(ft) == SECNET_OK);
            {
                secnet_file_info_t info;
                assert(secnet_file_get_info(ft, &info) == SECNET_OK);
                assert(info.completed == 1);
            }
        }
        secnet_file_destroy(ft);
        secnet_connection_close(cconn);
        secnet_session_destroy(csess);
        secnet_peer_destroy(cpeer);
        secnet_tls_context_destroy(ctls);
        secnet_destroy(cctx);
        _exit(0);
    }
    {
        secnet_connection_t *sconn = NULL;
        secnet_peer_t *speer = NULL;
        secnet_session_t *ssess = NULL;
        secnet_tls_context_t *stls = NULL;
        secnet_file_config_t fc;
        secnet_file_transfer_t *rx = NULL;
        secnet_file_info_t info;
        server_tls_accept(cert_dir, ctx, l, port, &sconn, &speer, &ssess, &stls);
        secnet_file_config_init(&fc);
        fc.role = SECNET_FILE_RECEIVER;
        fc.path = dst_dir;
        fc.chunk_size = 8192;
        fc.timeout_ms = 3000;
        assert(secnet_file_create(ctx, ssess, &fc, &rx) == SECNET_OK);
        if (async_mode) {
            assert(secnet_file_start_async(rx) == SECNET_OK);
            for (int i = 0; i < 5000 &&
                 secnet_file_async_state_of(rx) != SECNET_FILE_ASYNC_COMPLETED; i++) {
                secnet_status_t st = secnet_file_poll_async(rx, 5);
                if (st != SECNET_OK) {
                    break;
                }
            }
            assert(secnet_file_async_state_of(rx) == SECNET_FILE_ASYNC_COMPLETED);
        } else {
            assert(secnet_file_run(rx) == SECNET_OK);
        }
        assert(secnet_file_get_info(rx, &info) == SECNET_OK);
        assert(info.completed == 1 && info.transferred == (uint64_t)total);
        assert(strlen(info.sha256) == 64);
        secnet_file_destroy(rx);
        secnet_connection_close(sconn);
        secnet_session_destroy(ssess);
        secnet_peer_destroy(speer);
        secnet_tls_context_destroy(stls);
    }
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    {
        struct stat stbuf;
        FILE *a = fopen(src, "rb"), *b = fopen(dst, "rb");
        unsigned char ba[4096], bb[4096];
        size_t na, nb;
        assert(stat(dst, &stbuf) == 0 && (size_t)stbuf.st_size == total);
        assert(stat((snprintf(src, sizeof(src), "%s/demo.bin.part", dst_dir), src), &stbuf) != 0);
        assert(a != NULL && b != NULL);
        while ((na = fread(ba, 1, sizeof(ba), a)) > 0) {
            nb = fread(bb, 1, na, b);
            assert(nb == na && memcmp(ba, bb, na) == 0);
        }
        fclose(a);
        fclose(b);
    }
    secnet_listener_close(l);
    secnet_destroy(ctx);
    remove(src);
    snprintf(src, sizeof(src), "%s/demo.bin", src_dir);
    remove(src);
    snprintf(dst, sizeof(dst), "%s/demo.bin", dst_dir);
    remove(dst);
    rmdir(src_dir);
    rmdir(dst_dir);
    printf("example: %s file transfer OK\n", async_mode ? "async" : "blocking");
}

int main(int argc, char **argv) {
    const char *cert_dir = argc > 1 ? argv[1] : "tests/certs";
    demo_tcp_messaging();
    demo_discovery();
    demo_file_transfer(cert_dir, 0);
    demo_file_transfer(cert_dir, 1);
    printf("examples OK\n");
    return 0;
}
