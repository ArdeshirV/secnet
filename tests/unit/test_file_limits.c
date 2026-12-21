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

#define F_META   0x03u
#define F_RESUME 0x04u
#define F_DATA   0x05u
#define F_FIN    0x06u
#define F_ERR    0x07u

static const char *g_cert_dir = "tests/certs";
static const char *g_empty_sha =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

static void sleep_ms(unsigned ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    nanosleep(&ts, NULL);
}

static void dummy_cb(void *ud, secnet_status_t st, size_t n) {
    (void)ud; (void)st; (void)n;
}

static void put_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put_u64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        p[7 - i] = (uint8_t)(v >> (i * 8));
    }
}

static uint64_t get_u64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) {
        v = (v << 8) | p[i];
    }
    return v;
}

static void hex_to_raw(const char *hex, uint8_t *out) {
    for (size_t i = 0; i < 32; i++) {
        unsigned v = 0;
        assert(sscanf(hex + i * 2, "%2x", &v) == 1);
        out[i] = (uint8_t)v;
    }
}

static void make_tls_ctx(secnet_tls_mode_t mode, secnet_tls_context_t **out) {
    secnet_tls_config_t tc;
    char ca[512], cert[512], key[512];
    secnet_tls_config_init(&tc);
    tc.mode = mode;
    if (mode == SECNET_TLS_CLIENT) {
        snprintf(ca, sizeof(ca), "%s/ca.pem", g_cert_dir);
        tc.ca_file = ca;
    } else {
        snprintf(cert, sizeof(cert), "%s/server.pem", g_cert_dir);
        snprintf(key, sizeof(key), "%s/server.key", g_cert_dir);
        tc.cert_file = cert;
        tc.key_file = key;
    }
    assert(secnet_tls_context_create(&tc, out) == SECNET_OK);
}

enum script {
    S_OVERFLOW_DUP = 1,
    S_OVERSIZE_CHUNK,
    S_TOTAL_OVER_MAX,
    S_EMPTY_OK
};

static void peer_proc(uint16_t port, int script, const char *name) {
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_connection_t *conn = NULL;
    secnet_peer_t *peer = NULL;
    secnet_session_t *session = NULL;
    secnet_tls_context_t *cctx = NULL;
    secnet_endpoint_t ep;
    secnet_operation_t *op = NULL;
    uint8_t meta[2 + 8 + 256];
    size_t nlen = strlen(name);
    size_t sent = 0;
    uint8_t rx[64];
    secnet_frame_header_t hdr;
    uint32_t plen = 0;
    uint64_t total = (script == S_EMPTY_OK) ? 0 : (script == S_TOTAL_OVER_MAX ? 64 : 8);
    secnet_status_t st;

    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    ep.port = port;
    assert(secnet_connect(ctx, &ep, 2000, &conn) == SECNET_OK);
    make_tls_ctx(SECNET_TLS_CLIENT, &cctx);
    assert(secnet_peer_create(ctx, &ep, &peer) == SECNET_OK);
    assert(secnet_peer_set_connection(peer, conn) == SECNET_OK);
    assert(secnet_peer_set_tls_context(peer, cctx) == SECNET_OK);
    assert(secnet_session_create(ctx, peer, &session) == SECNET_OK);
    assert(secnet_session_establish(session, 2000, dummy_cb, NULL, &op) == SECNET_OK);
    for (int k = 0; k < 500 &&
         secnet_session_get_state(session) != (secnet_status_t)SECNET_SESSION_ESTABLISHED; k++) {
        secnet_context_poll(ctx, 10);
        sleep_ms(1);
    }
    assert(secnet_session_get_state(session) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);

    put_u16(meta, (uint16_t)nlen);
    put_u64(meta + 2, total);
    memcpy(meta + 10, name, nlen);
    assert(secnet_connection_send_frame(conn, F_META, meta,
                                        (uint32_t)(10 + nlen), 2000, &sent) == SECNET_OK);
    if (script == S_TOTAL_OVER_MAX) {
        st = secnet_connection_recv_frame(conn, rx, sizeof(rx), 2000, &hdr, &plen);
        assert(st == SECNET_OK && hdr.flags == F_ERR && plen == 4);
    } else {
        st = secnet_connection_recv_frame(conn, rx, sizeof(rx), 2000, &hdr, &plen);
        assert(st == SECNET_OK && hdr.flags == F_RESUME && plen == 8);
        assert(get_u64(rx) == 0);
        if (script == S_OVERFLOW_DUP) {
            uint8_t payload[8 + 8];
            /* near-UINT64_MAX offset with small length: old overflow check
             * wrapped and accepted it as a duplicate offset. */
            put_u64(payload, UINT64_MAX - 4);
            memset(payload + 8, 'A', 8);
            assert(secnet_connection_send_frame(conn, F_DATA, payload,
                                                (uint32_t)sizeof(payload), 2000,
                                                &sent) == SECNET_OK);
            st = secnet_connection_recv_frame(conn, rx, sizeof(rx), 2000, &hdr, &plen);
            assert(st == SECNET_OK && hdr.flags == F_ERR && plen == 4);
        } else if (script == S_OVERSIZE_CHUNK) {
            uint8_t payload[8 + 16];
            put_u64(payload, 0);
            memset(payload + 8, 'B', 16);
            assert(secnet_connection_send_frame(conn, F_DATA, payload,
                                                (uint32_t)sizeof(payload), 2000,
                                                &sent) == SECNET_OK);
            st = secnet_connection_recv_frame(conn, rx, sizeof(rx), 2000, &hdr, &plen);
            assert(st == SECNET_OK && hdr.flags == F_ERR && plen == 4);
        } else {
            uint8_t fin[8 + 32];
            uint8_t raw[32];
            put_u64(fin, 0);
            hex_to_raw(g_empty_sha, raw);
            memcpy(fin + 8, raw, 32);
            assert(secnet_connection_send_frame(conn, F_FIN, fin,
                                                (uint32_t)sizeof(fin), 2000,
                                                &sent) == SECNET_OK);
            st = secnet_connection_recv_frame(conn, rx, sizeof(rx), 2000, &hdr, &plen);
            assert(st == SECNET_OK && hdr.flags == F_FIN && plen == 8);
        }
    }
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
    for (uint32_t p = 48520; p < 48620; p++) {
        secnet_listener_t *l = NULL;
        ep.port = (uint16_t)p;
        if (secnet_listen(ctx, &ep, 8, &l) == SECNET_OK) {
            *port_out = (uint16_t)p;
            return l;
        }
    }
    return NULL;
}

static void session_setup(secnet_context_t *ctx, secnet_listener_t *listener,
                          uint16_t port, secnet_connection_t **conn_out,
                          secnet_peer_t **peer_out, secnet_session_t **sess_out,
                          secnet_tls_context_t **tls_out) {
    secnet_endpoint_t ep;
    secnet_operation_t *op = NULL;
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    ep.port = port;
    assert(secnet_listener_accept(listener, 3000, conn_out) == SECNET_OK);
    make_tls_ctx(SECNET_TLS_SERVER, tls_out);
    assert(secnet_peer_create(ctx, &ep, peer_out) == SECNET_OK);
    assert(secnet_peer_set_connection(*peer_out, *conn_out) == SECNET_OK);
    assert(secnet_peer_set_tls_context(*peer_out, *tls_out) == SECNET_OK);
    assert(secnet_session_create(ctx, *peer_out, sess_out) == SECNET_OK);
    assert(secnet_session_establish(*sess_out, 3000, dummy_cb, NULL, &op) == SECNET_OK);
    for (int k = 0; k < 1000 &&
         secnet_session_get_state(*sess_out) != (secnet_status_t)SECNET_SESSION_ESTABLISHED; k++) {
        secnet_context_poll(ctx, 10);
        sleep_ms(1);
    }
    assert(secnet_session_get_state(*sess_out) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);
}

static void run_async_case(secnet_context_t *ctx, secnet_listener_t *listener,
                           uint16_t port, const char *recv_dir, int script,
                           const char *name, uint64_t max_size,
                           secnet_file_async_state_t expect,
                           secnet_status_t expect_st) {
    pid_t pid;
    int status = 0;
    secnet_connection_t *conn = NULL;
    secnet_peer_t *peer = NULL;
    secnet_session_t *session = NULL;
    secnet_tls_context_t *tls = NULL;
    secnet_file_config_t fc;
    secnet_file_transfer_t *rx = NULL;
    secnet_status_t last = SECNET_OK;
    char dest[768];
    int i;

    snprintf(dest, sizeof(dest), "%s/%s", recv_dir, name);
    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        peer_proc(port, script, name);
        _exit(0);
    }
    session_setup(ctx, listener, port, &conn, &peer, &session, &tls);

    secnet_file_config_init(&fc);
    fc.role = SECNET_FILE_RECEIVER;
    fc.path = recv_dir;
    fc.chunk_size = 64;
    fc.max_size = max_size;
    fc.timeout_ms = 1000;
    assert(secnet_file_create(ctx, session, &fc, &rx) == SECNET_OK);
    assert(secnet_file_start_async(rx) == SECNET_OK);
    for (i = 0; i < 500; i++) {
        secnet_file_async_state_t s = secnet_file_async_state_of(rx);
        if (s == SECNET_FILE_ASYNC_COMPLETED || s == SECNET_FILE_ASYNC_FAILED ||
            s == SECNET_FILE_ASYNC_CANCELLED) {
            break;
        }
        last = secnet_file_poll_async(rx, 10);
        if (last != SECNET_OK) {
            break;
        }
    }
    assert(secnet_file_async_state_of(rx) == expect);
    if (expect == SECNET_FILE_ASYNC_COMPLETED) {
        struct stat stbuf;
        secnet_file_info_t info;
        assert(secnet_file_get_info(rx, &info) == SECNET_OK);
        assert(info.completed == 1 && info.total_size == 0 && info.transferred == 0);
        assert(strcmp(info.sha256, g_empty_sha) == 0);
        assert(stat(dest, &stbuf) == 0 && stbuf.st_size == 0);
    } else {
        struct stat stbuf;
        assert(last == expect_st);
        assert(stat(dest, &stbuf) != 0);
    }
    assert(secnet_file_destroy(rx) == SECNET_OK);
    secnet_connection_close(conn);
    secnet_session_destroy(session);
    secnet_peer_destroy(peer);
    secnet_tls_context_destroy(tls);
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int main(int argc, char **argv) {
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_listener_t *listener;
    uint16_t port = 0;
    char recv_dir[] = "/tmp/secnet_flim_XXXXXX";
    char src[512];
    secnet_file_config_t fc;
    secnet_file_transfer_t *tx = NULL;

    g_cert_dir = argc > 1 ? argv[1] : "tests/certs";
    assert(mkdtemp(recv_dir) != NULL);
    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    listener = open_listener(ctx, &port);
    assert(listener != NULL);

    /* Receiver: near-UINT64_MAX offset must not wrap into "duplicate" accept. */
    run_async_case(ctx, listener, port, recv_dir, S_OVERFLOW_DUP, "oflow.bin",
                   SECNET_FILE_DEFAULT_MAX_SIZE, SECNET_FILE_ASYNC_FAILED,
                   SECNET_ERR_INVALID_STATE);
    /* Receiver: chunk longer than declared total -> LIMIT. */
    run_async_case(ctx, listener, port, recv_dir, S_OVERSIZE_CHUNK, "over.bin",
                   SECNET_FILE_DEFAULT_MAX_SIZE, SECNET_FILE_ASYNC_FAILED,
                   SECNET_ERR_LIMIT);
    /* Receiver: META total above configured max_size -> LIMIT. */
    run_async_case(ctx, listener, port, recv_dir, S_TOTAL_OVER_MAX, "big.bin",
                   32, SECNET_FILE_ASYNC_FAILED, SECNET_ERR_LIMIT);
    /* Receiver: zero-length file completes and publishes empty file. */
    run_async_case(ctx, listener, port, recv_dir, S_EMPTY_OK, "empty.bin",
                   SECNET_FILE_DEFAULT_MAX_SIZE, SECNET_FILE_ASYNC_COMPLETED,
                   SECNET_OK);

    /* Sender: local file larger than max_size fails with LIMIT before META,
     * including a >4 GiB sparse file (64-bit size arithmetic). */
    {
        char src_dir[] = "/tmp/secnet_flim_src_XXXXXX";
        char bigsrc[512];
        FILE *f;
        size_t total = 100;
        secnet_endpoint_t ep;
        secnet_connection_t *conn = NULL;
        secnet_peer_t *peer = NULL;
        secnet_session_t *session = NULL;
        secnet_tls_context_t *tls = NULL;
        pid_t pid;
        int status = 0;

        assert(mkdtemp(src_dir) != NULL);
        snprintf(src, sizeof(src), "%s/toobig.bin", src_dir);
        f = fopen(src, "wb");
        assert(f != NULL);
        for (size_t i = 0; i < total; i++) {
            assert(fputc((int)i, f) != EOF);
        }
        fclose(f);
        snprintf(bigsrc, sizeof(bigsrc), "%s/sparse5g.bin", src_dir);
        {
            int fd;
            f = fopen(bigsrc, "wb");
            assert(f != NULL);
            fd = fileno(f);
            assert(ftruncate(fd, (off_t)5 * 1024 * 1024 * 1024) == 0);
            fclose(f);
        }

        pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            memset(&ep, 0, sizeof(ep));
            strcpy(ep.host, "127.0.0.1");
            ep.port = port;
            assert(secnet_connect(ctx, &ep, 2000, &conn) == SECNET_OK);
            make_tls_ctx(SECNET_TLS_CLIENT, &tls);
            assert(secnet_peer_create(ctx, &ep, &peer) == SECNET_OK);
            assert(secnet_peer_set_connection(peer, conn) == SECNET_OK);
            assert(secnet_peer_set_tls_context(peer, tls) == SECNET_OK);
            assert(secnet_session_create(ctx, peer, &session) == SECNET_OK);
            {
                secnet_operation_t *op = NULL;
                assert(secnet_session_establish(session, 2000, dummy_cb, NULL, &op) == SECNET_OK);
            }
            for (int k = 0; k < 500 &&
                 secnet_session_get_state(session) != (secnet_status_t)SECNET_SESSION_ESTABLISHED; k++) {
                secnet_context_poll(ctx, 10);
                sleep_ms(1);
            }
            assert(secnet_session_get_state(session) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);
            secnet_file_config_init(&fc);
            fc.role = SECNET_FILE_SENDER;
            fc.path = src;
            fc.max_size = 50;
            fc.chunk_size = 32;
            fc.timeout_ms = 1000;
            assert(secnet_file_create(ctx, session, &fc, &tx) == SECNET_OK);
            assert(secnet_file_start_async(tx) == SECNET_OK);
            for (int k = 0; k < 100 &&
                 secnet_file_async_state_of(tx) != SECNET_FILE_ASYNC_FAILED &&
                 secnet_file_async_state_of(tx) != SECNET_FILE_ASYNC_COMPLETED; k++) {
                if (secnet_file_poll_async(tx, 10) != SECNET_OK) {
                    break;
                }
            }
            assert(secnet_file_async_state_of(tx) == SECNET_FILE_ASYNC_FAILED);
            assert(secnet_file_destroy(tx) == SECNET_OK);
            secnet_file_config_init(&fc);
            fc.role = SECNET_FILE_SENDER;
            fc.path = bigsrc;
            fc.max_size = SECNET_FILE_DEFAULT_MAX_SIZE;
            fc.chunk_size = 4096;
            fc.timeout_ms = 1000;
            tx = NULL;
            assert(secnet_file_create(ctx, session, &fc, &tx) == SECNET_OK);
            assert(secnet_file_start_async(tx) == SECNET_OK);
            assert(secnet_file_poll_async(tx, 10) == SECNET_ERR_LIMIT);
            assert(secnet_file_async_state_of(tx) == SECNET_FILE_ASYNC_FAILED);
            assert(secnet_file_destroy(tx) == SECNET_OK);
            secnet_connection_close(conn);
            secnet_session_destroy(session);
            secnet_peer_destroy(peer);
            secnet_tls_context_destroy(tls);
            secnet_destroy(ctx);
            _exit(0);
        }
        memset(&ep, 0, sizeof(ep));
        strcpy(ep.host, "127.0.0.1");
        ep.port = port;
        {
            secnet_connection_t *sconn = NULL;
            secnet_peer_t *speer = NULL;
            secnet_session_t *ssess = NULL;
            secnet_tls_context_t *stls = NULL;
            secnet_operation_t *sop = NULL;
            assert(secnet_listener_accept(listener, 3000, &sconn) == SECNET_OK);
            make_tls_ctx(SECNET_TLS_SERVER, &stls);
            assert(secnet_peer_create(ctx, &ep, &speer) == SECNET_OK);
            assert(secnet_peer_set_connection(speer, sconn) == SECNET_OK);
            assert(secnet_peer_set_tls_context(speer, stls) == SECNET_OK);
            assert(secnet_session_create(ctx, speer, &ssess) == SECNET_OK);
            assert(secnet_session_establish(ssess, 3000, dummy_cb, NULL, &sop) == SECNET_OK);
            for (int k = 0; k < 1000 &&
                 secnet_session_get_state(ssess) != (secnet_status_t)SECNET_SESSION_ESTABLISHED; k++) {
                secnet_context_poll(ctx, 10);
                sleep_ms(1);
            }
            assert(secnet_session_get_state(ssess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);
            sleep_ms(200);
            secnet_connection_close(sconn);
            secnet_session_destroy(ssess);
            secnet_peer_destroy(speer);
            secnet_tls_context_destroy(stls);
        }
        assert(waitpid(pid, &status, 0) == pid);
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        remove(src);
        remove(bigsrc);
        rmdir(src_dir);
    }

    secnet_listener_close(listener);
    secnet_destroy(ctx);
    {
        const char *names[] = {"oflow.bin", "over.bin", "big.bin", "empty.bin"};
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
            char p[768];
            snprintf(p, sizeof(p), "%s/%s", recv_dir, names[i]);
            remove(p);
            snprintf(p, sizeof(p), "%s/%s.part", recv_dir, names[i]);
            remove(p);
        }
    }
    rmdir(recv_dir);
    printf("File transfer size/offset limits OK\n");
    return 0;
}
