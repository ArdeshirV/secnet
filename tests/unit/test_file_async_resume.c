#define _POSIX_C_SOURCE 200809L
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#include "secnet/secnet.h"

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

static secnet_tls_context_t *make_tls(const char *dir, int server) {
    secnet_tls_config_t tc;
    secnet_tls_context_t *out = NULL;
    char ca[512], cert[512], key[512];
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

static void write_pattern(const char *path, size_t len) {
    FILE *fp = fopen(path, "wb");
    unsigned char buf[65536];
    size_t off = 0;
    assert(fp != NULL);
    while (off < len) {
        size_t n = len - off > sizeof(buf) ? sizeof(buf) : len - off;
        for (size_t i = 0; i < n; i++) {
            buf[i] = (unsigned char)(((off + i) * 37u + 11u) & 0xffu);
        }
        assert(fwrite(buf, 1, n, fp) == n);
        off += n;
    }
    fclose(fp);
}

/* Sender child: one round. On round 1 the connection will be closed by the
 * receiver after cancellation; any terminal state is acceptable then. On
 * round 2 the transfer must complete. */
static void sender_proc(const char *cert_dir, uint16_t port, const char *path,
                        int expect_complete) {
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_connection_t *conn = NULL;
    secnet_peer_t *peer = NULL;
    secnet_session_t *session = NULL;
    secnet_tls_context_t *cctx;
    secnet_endpoint_t ep;
    secnet_operation_t *op = NULL;
    secnet_file_config_t fc;
    secnet_file_transfer_t *ft = NULL;

    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    ep.port = port;
    assert(secnet_connect(ctx, &ep, 3000, &conn) == SECNET_OK);
    cctx = make_tls(cert_dir, 0);
    assert(secnet_peer_create(ctx, &ep, &peer) == SECNET_OK);
    assert(secnet_peer_set_connection(peer, conn) == SECNET_OK);
    assert(secnet_peer_set_tls_context(peer, cctx) == SECNET_OK);
    assert(secnet_session_create(ctx, peer, &session) == SECNET_OK);
    assert(secnet_session_establish(session, 3000, dummy_cb, NULL, &op) == SECNET_OK);
    for (int i = 0; i < 1000 &&
         secnet_session_get_state(session) != (secnet_status_t)SECNET_SESSION_ESTABLISHED; i++) {
        secnet_context_poll(ctx, 10);
        sleep_ms(1);
    }
    assert(secnet_session_get_state(session) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);

    secnet_file_config_init(&fc);
    fc.role = SECNET_FILE_SENDER;
    fc.path = path;
    fc.chunk_size = 4096;
    fc.timeout_ms = 2000;
    assert(secnet_file_create(ctx, session, &fc, &ft) == SECNET_OK);
    assert(secnet_file_start_async(ft) == SECNET_OK);
    for (int i = 0; i < 3000 &&
         secnet_file_async_state_of(ft) != SECNET_FILE_ASYNC_COMPLETED; i++) {
        secnet_status_t st = secnet_file_poll_async(ft, 10);
        if (st != SECNET_OK) {
            break;
        }
    }
    if (expect_complete) {
        assert(secnet_file_async_state_of(ft) == SECNET_FILE_ASYNC_COMPLETED);
    } else {
        assert(secnet_file_async_state_of(ft) != SECNET_FILE_ASYNC_COMPLETED);
    }
    secnet_file_destroy(ft);
    secnet_connection_close(conn);
    secnet_session_destroy(session);
    secnet_peer_destroy(peer);
    secnet_tls_context_destroy(cctx);
    secnet_destroy(ctx);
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

int main(int argc, char **argv) {
    const char *cert_dir = argc > 1 ? argv[1] : "tests/certs";
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_listener_t *listener;
    uint16_t port = 0;
    char src_dir[] = "/tmp/secnet_ares_src_XXXXXX";
    char recv_dir[] = "/tmp/secnet_ares_dst_XXXXXX";
    char src[512], dst[512], part[520];
    const size_t total = 4u * 1024u * 1024u;
    pid_t pid;
    int status = 0;
    off_t part_size;

    assert(mkdtemp(src_dir) != NULL);
    assert(mkdtemp(recv_dir) != NULL);
    snprintf(src, sizeof(src), "%s/resume.bin", src_dir);
    snprintf(dst, sizeof(dst), "%s/resume.bin", recv_dir);
    snprintf(part, sizeof(part), "%s/resume.bin.part", recv_dir);
    write_pattern(src, total);

    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    listener = open_listener(ctx, &port);
    assert(listener != NULL);

    /* ---------- Round 1: cancel mid-transfer, expect .part remained ---------- */
    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        sender_proc(cert_dir, port, src, 0);
        _exit(0);
    }
    {
        secnet_endpoint_t ep;
        secnet_connection_t *server = NULL;
        secnet_peer_t *speer = NULL;
        secnet_session_t *ssess = NULL;
        secnet_tls_context_t *sctx;
        secnet_operation_t *op = NULL;
        secnet_file_config_t fc;
        secnet_file_transfer_t *rx = NULL;
        secnet_file_info_t info;

        memset(&ep, 0, sizeof(ep));
        strcpy(ep.host, "127.0.0.1");
        ep.port = port;
        assert(secnet_listener_accept(listener, 3000, &server) == SECNET_OK);
        sctx = make_tls(cert_dir, 1);
        assert(secnet_peer_create(ctx, &ep, &speer) == SECNET_OK);
        assert(secnet_peer_set_connection(speer, server) == SECNET_OK);
        assert(secnet_peer_set_tls_context(speer, sctx) == SECNET_OK);
        assert(secnet_session_create(ctx, speer, &ssess) == SECNET_OK);
        assert(secnet_session_establish(ssess, 3000, dummy_cb, NULL, &op) == SECNET_OK);
        for (int i = 0; i < 1000 &&
             secnet_session_get_state(ssess) != (secnet_status_t)SECNET_SESSION_ESTABLISHED; i++) {
            secnet_context_poll(ctx, 10);
            sleep_ms(1);
        }
        assert(secnet_session_get_state(ssess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);

        secnet_file_config_init(&fc);
        fc.role = SECNET_FILE_RECEIVER;
        fc.path = recv_dir;
        fc.chunk_size = 4096;
        fc.timeout_ms = 2000;
        assert(secnet_file_create(ctx, ssess, &fc, &rx) == SECNET_OK);
        assert(secnet_file_start_async(rx) == SECNET_OK);
        for (int i = 0; i < 3000; i++) {
            secnet_status_t st = secnet_file_poll_async(rx, 10);
            if (st != SECNET_OK) {
                break;
            }
            if (secnet_file_get_info(rx, &info) == SECNET_OK &&
                info.transferred >= 256u * 1024u) {
                assert(secnet_file_cancel(rx) == SECNET_OK);
            }
            if (secnet_file_async_state_of(rx) == SECNET_FILE_ASYNC_CANCELLED) {
                break;
            }
        }
        assert(secnet_file_async_state_of(rx) == SECNET_FILE_ASYNC_CANCELLED);
        secnet_file_destroy(rx);
        secnet_connection_close(server);
        secnet_session_destroy(ssess);
        secnet_peer_destroy(speer);
        secnet_tls_context_destroy(sctx);
    }
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    {
        struct stat stp;
        assert(stat(part, &stp) == 0);
        part_size = stp.st_size;
        assert(part_size > 0 && (size_t)part_size < total);
        assert(stat(dst, &stp) != 0); /* not published */
    }

    /* ---------- Round 2: resume from .part and complete ---------- */
    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        sender_proc(cert_dir, port, src, 1);
        _exit(0);
    }
    {
        secnet_endpoint_t ep;
        secnet_connection_t *server = NULL;
        secnet_peer_t *speer = NULL;
        secnet_session_t *ssess = NULL;
        secnet_tls_context_t *sctx;
        secnet_operation_t *op = NULL;
        secnet_file_config_t fc;
        secnet_file_transfer_t *rx = NULL;
        secnet_file_info_t info;

        memset(&ep, 0, sizeof(ep));
        strcpy(ep.host, "127.0.0.1");
        ep.port = port;
        assert(secnet_listener_accept(listener, 3000, &server) == SECNET_OK);
        sctx = make_tls(cert_dir, 1);
        assert(secnet_peer_create(ctx, &ep, &speer) == SECNET_OK);
        assert(secnet_peer_set_connection(speer, server) == SECNET_OK);
        assert(secnet_peer_set_tls_context(speer, sctx) == SECNET_OK);
        assert(secnet_session_create(ctx, speer, &ssess) == SECNET_OK);
        assert(secnet_session_establish(ssess, 3000, dummy_cb, NULL, &op) == SECNET_OK);
        for (int i = 0; i < 1000 &&
             secnet_session_get_state(ssess) != (secnet_status_t)SECNET_SESSION_ESTABLISHED; i++) {
            secnet_context_poll(ctx, 10);
            sleep_ms(1);
        }
        assert(secnet_session_get_state(ssess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);

        secnet_file_config_init(&fc);
        fc.role = SECNET_FILE_RECEIVER;
        fc.path = recv_dir;
        fc.chunk_size = 4096;
        fc.timeout_ms = 2000;
        assert(secnet_file_create(ctx, ssess, &fc, &rx) == SECNET_OK);
        assert(secnet_file_start_async(rx) == SECNET_OK);
        for (int i = 0; i < 5000 &&
             secnet_file_async_state_of(rx) != SECNET_FILE_ASYNC_COMPLETED; i++) {
            secnet_status_t st = secnet_file_poll_async(rx, 10);
            if (st != SECNET_OK) {
                break;
            }
        }
        assert(secnet_file_async_state_of(rx) == SECNET_FILE_ASYNC_COMPLETED);
        assert(secnet_file_get_info(rx, &info) == SECNET_OK);
        assert(info.transferred == (uint64_t)total);
        assert(strlen(info.sha256) == 64);
        secnet_file_destroy(rx);
        secnet_connection_close(server);
        secnet_session_destroy(ssess);
        secnet_peer_destroy(speer);
        secnet_tls_context_destroy(sctx);
    }
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    {
        struct stat stp;
        assert(stat(part, &stp) != 0); /* published, .part removed */
    }
    {
        FILE *f = fopen(dst, "rb");
        unsigned char buf[65536];
        size_t off = 0;
        assert(f != NULL);
        while (off < total) {
            size_t n = total - off > sizeof(buf) ? sizeof(buf) : total - off;
            assert(fread(buf, 1, n, f) == n);
            for (size_t i = 0; i < n; i++) {
                unsigned char expect = (unsigned char)(((off + i) * 37u + 11u) & 0xffu);
                assert(buf[i] == expect);
            }
            off += n;
        }
        assert(fgetc(f) == EOF);
        fclose(f);
    }

    secnet_listener_close(listener);
    secnet_destroy(ctx);
    remove(src); remove(dst); rmdir(src_dir); rmdir(recv_dir);
    printf("Async resume (%ld bytes retained) OK\n", (long)part_size);
    return 0;
}
