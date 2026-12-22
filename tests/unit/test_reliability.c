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

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

static void sleep_ms(unsigned ms) { secnet_test_sleep_ms(ms); }

static void dummy_cb(void *ud, secnet_status_t st, size_t n) {
    (void)ud; (void)st; (void)n;
}

static secnet_listener_t *open_listener(secnet_context_t *ctx, uint16_t *port_out) {
    secnet_endpoint_t ep;
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    for (uint32_t p = 51200; p < 65535; p++) {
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
    char ca[600], cert[600], key[600];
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

static void make_temp_dir(char *out, size_t cap) {
#ifdef _WIN32
    char tmp[MAX_PATH];
    static unsigned counter;
    DWORD n = GetTempPathA(sizeof(tmp), tmp);
    assert(n > 0 && n < sizeof(tmp));
    snprintf(out, cap, "%s\\secnet_rel_%lu_%u", tmp,
             (unsigned long)GetCurrentProcessId(), counter++);
    assert(CreateDirectoryA(out, NULL) != 0 || GetLastError() == ERROR_ALREADY_EXISTS);
#else
    snprintf(out, cap, "/tmp/secnet_rel_XXXXXX");
    assert(mkdtemp(out) != NULL);
#endif
}

static void cleanup_temp_dir(const char *dir, const char *file) {
    char p[1024];
#ifdef _WIN32
    snprintf(p, sizeof(p), "%s\\%s", dir, file);
    remove(p);
    snprintf(p, sizeof(p), "%s\\%s.part", dir, file);
    remove(p);
    RemoveDirectoryA(dir);
#else
    snprintf(p, sizeof(p), "%s/%s", dir, file);
    remove(p);
    snprintf(p, sizeof(p), "%s/%s.part", dir, file);
    remove(p);
    rmdir(dir);
#endif
}

/* Concurrent independent contexts: each pair exchanges messages interleaved. */
static void test_concurrent_contexts(void) {
    enum { N = 3 };
    secnet_config_t cfg;
    secnet_context_t *ctx[N];
    secnet_listener_t *listener[N];
    secnet_endpoint_t ep[N];
    secnet_connection_t *client[N], *server[N];
    uint16_t port[N];
    char rx[64];
    size_t got;

    for (int i = 0; i < N; i++) {
        secnet_config_init(&cfg);
        assert(secnet_create(&cfg, &ctx[i]) == SECNET_OK);
        assert(secnet_start(ctx[i]) == SECNET_OK);
        listener[i] = open_listener(ctx[i], &port[i]);
        assert(listener[i] != NULL);
        memset(&ep[i], 0, sizeof(ep[i]));
        strcpy(ep[i].host, "127.0.0.1");
        ep[i].port = port[i];
    }
    for (int i = 0; i < N; i++) {
        assert(secnet_connect(ctx[i], &ep[i], 2000, &client[i]) == SECNET_OK);
    }
    for (int i = 0; i < N; i++) {
        assert(secnet_listener_accept(listener[i], 2000, &server[i]) == SECNET_OK);
        assert(secnet_connection_send_message(client[i], "ctx", 3, 2000) == SECNET_OK);
    }
    for (int i = 0; i < N; i++) {
        assert(secnet_connection_recv_message(server[i], rx, sizeof(rx), 2000, &got) == SECNET_OK);
        assert(got == 3 && memcmp(rx, "ctx", 3) == 0);
        assert(secnet_connection_send_message(server[i], "ok", 2, 2000) == SECNET_OK);
        assert(secnet_connection_recv_message(client[i], rx, sizeof(rx), 2000, &got) == SECNET_OK);
        assert(got == 2 && memcmp(rx, "ok", 2) == 0);
        secnet_connection_close(client[i]);
        secnet_connection_close(server[i]);
        secnet_listener_close(listener[i]);
        secnet_destroy(ctx[i]);
    }
    printf("concurrent contexts OK\n");
}

/* Repeated async transfers on one TLS session plus slow-receiver pacing. */
static void fill_file(const char *path, size_t len, unsigned seed) {
    FILE *f = fopen(path, "wb");
    unsigned char buf[4096];
    size_t off = 0;
    assert(f != NULL);
    while (off < len) {
        size_t n = len - off > sizeof(buf) ? sizeof(buf) : len - off;
        for (size_t i = 0; i < n; i++) {
            buf[i] = (unsigned char)(((off + i) * 37u + seed * 11u + 5u) & 0xffu);
        }
        assert(fwrite(buf, 1, n, f) == n);
        off += n;
    }
    fclose(f);
}

static int files_equal(const char *a, const char *b) {
    FILE *fa = fopen(a, "rb"), *fb = fopen(b, "rb");
    unsigned char ba[4096], bb[4096];
    size_t na, nb;
    int eq = 1;
    if (fa == NULL || fb == NULL) {
        if (fa) fclose(fa);
        if (fb) fclose(fb);
        return 0;
    }
    do {
        na = fread(ba, 1, sizeof(ba), fa);
        nb = fread(bb, 1, sizeof(bb), fb);
        if (na != nb || memcmp(ba, bb, na) != 0) {
            eq = 0;
            break;
        }
    } while (na > 0);
    fclose(fa);
    fclose(fb);
    return eq;
}

static void run_one_transfer(secnet_context_t *ctx, secnet_session_t *txsess,
                             secnet_session_t *rxsess, const char *src_dir,
                             const char *dst_dir, const char *name, size_t len,
                             unsigned seed, int slow_receiver, int check_mode) {
    char src[900], dst[900], part[900];
    secnet_file_config_t fc;
    secnet_file_transfer_t *tx = NULL, *rx = NULL;
    secnet_file_async_state_t ts, rs;
    int i;
#ifdef _WIN32
    (void)check_mode;
#endif

    snprintf(src, sizeof(src), "%s/%s", src_dir, name);
    snprintf(dst, sizeof(dst), "%s/%s", dst_dir, name);
    snprintf(part, sizeof(part), "%s/%s.part", dst_dir, name);
    fill_file(src, len, seed);

    secnet_file_config_init(&fc);
    fc.role = SECNET_FILE_SENDER;
    fc.path = src;
    fc.chunk_size = 2048;
    fc.timeout_ms = 5000;
    assert(secnet_file_create(ctx, txsess, &fc, &tx) == SECNET_OK);
    secnet_file_config_init(&fc);
    fc.role = SECNET_FILE_RECEIVER;
    fc.path = dst_dir;
    fc.chunk_size = 2048;
    fc.timeout_ms = 5000;
    assert(secnet_file_create(ctx, rxsess, &fc, &rx) == SECNET_OK);
    assert(secnet_file_start_async(tx) == SECNET_OK);
    assert(secnet_file_start_async(rx) == SECNET_OK);
    ts = secnet_file_async_state_of(tx);
    rs = secnet_file_async_state_of(rx);
    for (i = 0; i < 20000 &&
         (ts != SECNET_FILE_ASYNC_COMPLETED || rs != SECNET_FILE_ASYNC_COMPLETED); i++) {
        secnet_status_t st;
        st = secnet_file_poll_async(tx, 2);
        if (st != SECNET_OK) {
            break;
        }
        if (!slow_receiver || (i % 8) == 0) {
            st = secnet_file_poll_async(rx, 2);
            if (st != SECNET_OK) {
                break;
            }
        }
        ts = secnet_file_async_state_of(tx);
        rs = secnet_file_async_state_of(rx);
#ifndef _WIN32
        if (check_mode && rx != NULL &&
            secnet_file_async_state_of(rx) == SECNET_FILE_ASYNC_ACTIVE && len > 0) {
            struct stat sb;
            if (stat(part, &sb) == 0) {
                assert((sb.st_mode & 0077) == 0);
            }
        }
#endif
    }
    assert(ts == SECNET_FILE_ASYNC_COMPLETED);
    assert(rs == SECNET_FILE_ASYNC_COMPLETED);
    assert(files_equal(src, dst));
    {
        secnet_file_info_t info;
#ifndef _WIN32
        struct stat sb;
        assert(stat(dst, &sb) == 0 && (size_t)sb.st_size == len);
        assert(stat(part, &sb) != 0);
#else
        FILE *check = fopen(part, "rb");
        assert(check == NULL);
        (void)part;
#endif
        assert(files_equal(src, dst));
        assert(secnet_file_get_info(rx, &info) == SECNET_OK);
        assert(info.completed == 1 && info.transferred == (uint64_t)len);
    }
    secnet_file_destroy(tx);
    secnet_file_destroy(rx);
    remove(src);
}

#ifndef _WIN32
/* Unwritable destination directory: receiver must fail cleanly, publish
 * nothing, and work again after permissions are restored. */
static void test_receiver_permission_failure(secnet_context_t *ctx,
                                            secnet_session_t *txsess,
                                            secnet_session_t *rxsess,
                                            const char *src_dir,
                                            const char *dst_dir) {
    char src[900], dst[900];
    secnet_file_config_t fc;
    secnet_file_transfer_t *tx = NULL, *rx = NULL;
    secnet_file_async_state_t rs = 0, ts = 0;
    int i;

    snprintf(src, sizeof(src), "%s/perm.bin", src_dir);
    snprintf(dst, sizeof(dst), "%s/perm.bin", dst_dir);
    fill_file(src, 4096, 9);
    assert(chmod(dst_dir, 0500) == 0);

    secnet_file_config_init(&fc);
    fc.role = SECNET_FILE_SENDER;
    fc.path = src;
    fc.chunk_size = 1024;
    fc.timeout_ms = 2000;
    assert(secnet_file_create(ctx, txsess, &fc, &tx) == SECNET_OK);
    secnet_file_config_init(&fc);
    fc.role = SECNET_FILE_RECEIVER;
    fc.path = dst_dir;
    fc.chunk_size = 1024;
    fc.timeout_ms = 2000;
    assert(secnet_file_create(ctx, rxsess, &fc, &rx) == SECNET_OK);
    assert(secnet_file_start_async(tx) == SECNET_OK);
    assert(secnet_file_start_async(rx) == SECNET_OK);
    for (i = 0; i < 5000; i++) {
        rs = secnet_file_async_state_of(rx);
        ts = secnet_file_async_state_of(tx);
        if ((rs == SECNET_FILE_ASYNC_FAILED || rs == SECNET_FILE_ASYNC_COMPLETED) &&
            (ts == SECNET_FILE_ASYNC_FAILED || ts == SECNET_FILE_ASYNC_COMPLETED)) {
            break;
        }
        (void)secnet_file_poll_async(tx, 2);
        (void)secnet_file_poll_async(rx, 2);
    }
    assert(rs == SECNET_FILE_ASYNC_FAILED);
    assert(ts != SECNET_FILE_ASYNC_COMPLETED);
    assert(access(dst, F_OK) != 0);
    secnet_file_destroy(tx);
    secnet_file_destroy(rx);
    assert(chmod(dst_dir, 0700) == 0);
    remove(src);

    /* Recovery after permission restore. */
    run_one_transfer(ctx, txsess, rxsess, src_dir, dst_dir, "perm-ok.bin",
                     4096, 10, 0, 0);
}
#endif

static void test_repeated_and_slow_transfers(const char *cert_dir) {
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_listener_t *listener;
    secnet_endpoint_t ep;
    secnet_connection_t *client = NULL, *server = NULL;
    secnet_peer_t *cpeer = NULL, *speer = NULL;
    secnet_session_t *csess = NULL, *ssess = NULL;
    secnet_tls_context_t *ctls = NULL, *stls = NULL;
    secnet_operation_t *op = NULL;
    uint16_t port = 0;
    char src_dir[600], dst_dir[600];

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
    ctls = make_tls(cert_dir, 0);
    stls = make_tls(cert_dir, 1);
    assert(secnet_peer_create(ctx, &ep, &cpeer) == SECNET_OK);
    assert(secnet_peer_set_connection(cpeer, client) == SECNET_OK);
    assert(secnet_peer_set_tls_context(cpeer, ctls) == SECNET_OK);
    assert(secnet_session_create(ctx, cpeer, &csess) == SECNET_OK);
    assert(secnet_peer_create(ctx, &ep, &speer) == SECNET_OK);
    assert(secnet_peer_set_connection(speer, server) == SECNET_OK);
    assert(secnet_peer_set_tls_context(speer, stls) == SECNET_OK);
    assert(secnet_session_create(ctx, speer, &ssess) == SECNET_OK);
    assert(secnet_session_establish(csess, 3000, dummy_cb, NULL, &op) == SECNET_OK);
    assert(secnet_session_establish(ssess, 3000, dummy_cb, NULL, &op) == SECNET_OK);
    for (int i = 0; i < 3000; i++) {
        if (secnet_session_get_state(csess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED &&
            secnet_session_get_state(ssess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED) {
            break;
        }
        secnet_context_poll(ctx, 5);
        sleep_ms(1);
    }
    assert(secnet_session_get_state(csess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);
    assert(secnet_session_get_state(ssess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);

    make_temp_dir(src_dir, sizeof(src_dir));
    make_temp_dir(dst_dir, sizeof(dst_dir));

    run_one_transfer(ctx, csess, ssess, src_dir, dst_dir, "r1.bin", 1024, 1, 0, 1);
    run_one_transfer(ctx, csess, ssess, src_dir, dst_dir, "r2.bin", 20000, 2, 0, 0);
    run_one_transfer(ctx, csess, ssess, src_dir, dst_dir, "slow.bin", 65536, 3, 1, 0);
    run_one_transfer(ctx, csess, ssess, src_dir, dst_dir, "m1.bin", 1024u * 1024u, 4, 0, 0);
    run_one_transfer(ctx, csess, ssess, src_dir, dst_dir, "m4.bin", 4u * 1024u * 1024u, 5, 0, 0);
#ifndef _WIN32
    if (geteuid() != 0) {
        test_receiver_permission_failure(ctx, csess, ssess, src_dir, dst_dir);
    }
#endif

    cleanup_temp_dir(src_dir, "none");
    cleanup_temp_dir(dst_dir, "none");

    secnet_connection_close(client);
    secnet_connection_close(server);
    secnet_session_destroy(csess);
    secnet_session_destroy(ssess);
    secnet_peer_destroy(cpeer);
    secnet_peer_destroy(speer);
    secnet_tls_context_destroy(ctls);
    secnet_tls_context_destroy(stls);
    secnet_listener_close(listener);
    secnet_destroy(ctx);
    printf("repeated + slow-receiver transfers OK\n");
}

int main(int argc, char **argv) {
    const char *cert_dir = argc > 1 ? argv[1] : "tests/certs";
    test_concurrent_contexts();
    if (argc > 1) {
        test_repeated_and_slow_transfers(cert_dir);
    }
    printf("Reliability tests OK\n");
    return 0;
}
