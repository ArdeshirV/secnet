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

static void fill_pattern(uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        buf[i] = (unsigned char)((i * 37u + 11u) & 0xffu);
    }
}

/* SHA-256 of fill_pattern(1000) */
static const char g_good_hex[] =
    "57799de80e3dd6e2ac4d40c41a150d1662f7f87d0d994776a2fdc37c39b0ea4e";

static void hex_to_raw(const char *hex, uint8_t *out) {
    for (size_t i = 0; i < 32; i++) {
        unsigned v = 0;
        assert(sscanf(hex + i * 2, "%2x", &v) == 1);
        out[i] = (uint8_t)v;
    }
}

enum script {
    S_CLOSE_BEFORE_META = 1,
    S_MALFORMED_META,
    S_VALID_META_EXPECT_ERR,
    S_FULL_BAD_HASH,
    S_FULL_GOOD_HASH_THEN_CLOSE,
    S_HOLD_OPEN,
    S_PARTIAL_META,
    S_PARTIAL_FIN
};

/* Child: connect, establish session, run scripted peer behavior. */
static void peer_proc(uint16_t port, int script, const char *name) {
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_connection_t *conn = NULL;
    secnet_peer_t *peer = NULL;
    secnet_session_t *session = NULL;
    secnet_tls_context_t *cctx = NULL;
    secnet_endpoint_t ep;
    secnet_operation_t *op = NULL;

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

    if (script == S_PARTIAL_META) {
        uint8_t hdr[4] = { 1, F_META, 1, 0 };
        size_t n = 0;
        sleep_ms(20);
        assert(secnet_connection_send(conn, hdr, sizeof(hdr), 2000, &n) == SECNET_OK);
        assert(n == sizeof(hdr));
        sleep_ms(80);
        secnet_connection_close(conn);
        conn = NULL;
    } else if (script == S_CLOSE_BEFORE_META) {
        sleep_ms(50);
        secnet_connection_close(conn);
        conn = NULL;
    } else if (script == S_HOLD_OPEN) {
        sleep_ms(300);
        secnet_connection_close(conn);
        conn = NULL;
    } else {
        uint8_t meta[2 + 8 + 256];
        size_t nlen = strlen(name);
        size_t sent = 0;
        uint8_t rx[64];
        secnet_frame_header_t hdr;
        uint32_t plen = 0;
        secnet_status_t st;

        put_u16(meta, (uint16_t)nlen);
        put_u64(meta + 2, 1000);
        memcpy(meta + 10, name, nlen);

        if (script == S_MALFORMED_META) {
            /* Declared name length exceeds frame payload. */
            put_u16(meta, 200);
            assert(secnet_connection_send_frame(conn, F_META, meta, 12, 2000,
                                                &sent) == SECNET_OK);
            st = secnet_connection_recv_frame(conn, rx, sizeof(rx), 2000, &hdr, &plen);
            assert(st == SECNET_OK && hdr.flags == F_ERR && plen == 4);
        } else if (script == S_VALID_META_EXPECT_ERR) {
            assert(secnet_connection_send_frame(conn, F_META, meta,
                                                (uint32_t)(10 + nlen), 2000,
                                                &sent) == SECNET_OK);
            st = secnet_connection_recv_frame(conn, rx, sizeof(rx), 2000, &hdr, &plen);
            assert(st == SECNET_OK && hdr.flags == F_ERR && plen == 4);
        } else {
            assert(secnet_connection_send_frame(conn, F_META, meta,
                                                (uint32_t)(10 + nlen), 2000,
                                                &sent) == SECNET_OK);
            st = secnet_connection_recv_frame(conn, rx, sizeof(rx), 2000, &hdr, &plen);
            assert(st == SECNET_OK && hdr.flags == F_RESUME && plen == 8);
            assert(get_u64(rx) == 0);
            {
                uint8_t payload[8 + 1000];
                put_u64(payload, 0);
                fill_pattern(payload + 8, 1000);
                assert(secnet_connection_send_frame(conn, F_DATA, payload,
                                                    (uint32_t)sizeof(payload), 2000,
                                                    &sent) == SECNET_OK);
            }
            if (script == S_PARTIAL_FIN) {
                /* Header announces a 40-byte FIN payload; send only 10 bytes. */
                uint8_t hdr[8] = { 1, F_FIN, 1, 0, 0, 0, 0, 40 };
                uint8_t ten[10] = {0};
                size_t n = 0;
                assert(secnet_connection_send(conn, hdr, sizeof(hdr), 2000, &n) == SECNET_OK);
                assert(secnet_connection_send(conn, ten, sizeof(ten), 2000, &n) == SECNET_OK);
                sleep_ms(50);
                secnet_connection_close(conn);
                conn = NULL;
            } else {
                uint8_t fin[8 + 32];
                uint8_t raw[32];
                put_u64(fin, 1000);
                if (script == S_FULL_BAD_HASH) {
                    memset(raw, 0, sizeof(raw));
                } else {
                    hex_to_raw(g_good_hex, raw);
                }
                memcpy(fin + 8, raw, 32);
                assert(secnet_connection_send_frame(conn, F_FIN, fin,
                                                    (uint32_t)sizeof(fin), 2000,
                                                    &sent) == SECNET_OK);
                if (script == S_FULL_GOOD_HASH_THEN_CLOSE) {
                    secnet_connection_close(conn);
                    conn = NULL;
                } else {
                    st = secnet_connection_recv_frame(conn, rx, sizeof(rx), 2000, &hdr, &plen);
                    assert(st == SECNET_OK && hdr.flags == F_ERR && plen == 4);
                }
            }
        }
    }
    if (conn != NULL) {
        secnet_connection_close(conn);
    }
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

static int path_exists(const char *p) {
    struct stat st;
    return stat(p, &st) == 0;
}

static void run_scenario(secnet_context_t *ctx, secnet_listener_t *listener,
                         uint16_t port, const char *recv_dir, int script,
                         const char *name, int cancel_mode,
                         secnet_file_async_state_t expect,
                         secnet_status_t expect_st, int preseed_dest,
                         size_t preseed_part_size) {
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

    snprintf(dest, sizeof(dest), "%s/%s", recv_dir, name);
    if (preseed_dest) {
        FILE *f = fopen(dest, "wb");
        assert(f != NULL);
        fputs("keep", f);
        fclose(f);
    }
    if (preseed_part_size > 0) {
        char pp[800];
        FILE *f;
        snprintf(pp, sizeof(pp), "%s/%s.part", recv_dir, name);
        f = fopen(pp, "wb");
        assert(f != NULL);
        for (size_t i = 0; i < preseed_part_size; i++) {
            fputc(0, f);
        }
        fclose(f);
    }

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
    fc.chunk_size = 1024;
    fc.timeout_ms = 1000;
    assert(secnet_file_create(ctx, session, &fc, &rx) == SECNET_OK);
    assert(secnet_file_start_async(rx) == SECNET_OK);

    if (cancel_mode == 1) {
        /* Cancel before any poll: negotiation must end CANCELLED. */
        assert(secnet_file_cancel(rx) == SECNET_OK);
        assert(secnet_file_poll_async(rx, 10) == SECNET_ERR_CANCELLED);
        last = SECNET_ERR_CANCELLED;
    } else if (cancel_mode == 2) {
        /* Pause during negotiation, poll while paused, resume, then cancel. */
        assert(secnet_file_poll_async(rx, 10) == SECNET_OK);
        assert(secnet_file_async_state_of(rx) == SECNET_FILE_ASYNC_NEGOTIATING);
        assert(secnet_file_pause_async(rx) == SECNET_OK);
        assert(secnet_file_async_state_of(rx) == SECNET_FILE_ASYNC_PAUSED);
        assert(secnet_file_poll_async(rx, 10) == SECNET_OK);
        assert(secnet_file_resume_async(rx) == SECNET_OK);
        assert(secnet_file_async_state_of(rx) == SECNET_FILE_ASYNC_NEGOTIATING);
        assert(secnet_file_cancel(rx) == SECNET_OK);
        assert(secnet_file_poll_async(rx, 10) == SECNET_ERR_CANCELLED);
        last = SECNET_ERR_CANCELLED;
    } else {
        for (int i = 0; i < 500; i++) {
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
    }

    assert(secnet_file_async_state_of(rx) == expect);
    if (expect == SECNET_FILE_ASYNC_COMPLETED) {
        secnet_file_info_t info;
        assert(secnet_file_get_info(rx, &info) == SECNET_OK);
        assert(info.completed == 1 && info.transferred == 1000);
        /* Repeated poll after COMPLETED returns OK. */
        assert(secnet_file_poll_async(rx, 10) == SECNET_OK);
        assert(path_exists(dest));
    } else {
        assert(last == expect_st);
        if (!preseed_dest) {
            assert(!path_exists(dest));
        }
        /* Terminal failure/cancel: further polls report INVALID_STATE. */
        assert(secnet_file_poll_async(rx, 10) == SECNET_ERR_INVALID_STATE);
        assert(secnet_file_pause_async(rx) == SECNET_ERR_INVALID_STATE);
        assert(secnet_file_resume_async(rx) == SECNET_ERR_INVALID_STATE);
    }

    /* Destroy in terminal state (and in-flight states covered elsewhere). */
    assert(secnet_file_destroy(rx) == SECNET_OK);
    if (conn != NULL) {
        secnet_connection_close(conn);
    }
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
    char recv_dir[] = "/tmp/secnet_afail_XXXXXX";
    char p[768];

    g_cert_dir = argc > 1 ? argv[1] : "tests/certs";
    assert(mkdtemp(recv_dir) != NULL);
    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    listener = open_listener(ctx, &port);
    assert(listener != NULL);

    /* META stage: close before META arrives -> bounded timeout or IO failure,
     * never COMPLETED and nothing published. */
    run_scenario(ctx, listener, port, recv_dir, S_CLOSE_BEFORE_META, "m-close.bin",
                 0, SECNET_FILE_ASYNC_FAILED, SECNET_ERR_IO, 0, 0);
    snprintf(p, sizeof(p), "%s/m-close.bin.part", recv_dir);
    assert(!path_exists(p));

    /* META stage: malformed metadata rejected (name_len beyond payload). */
    run_scenario(ctx, listener, port, recv_dir, S_MALFORMED_META, "m-malformed.bin",
                 0, SECNET_FILE_ASYNC_FAILED, SECNET_ERR_INVALID_ARGUMENT, 0, 0);

    /* META stage: existing destination rejected during negotiation. */
    run_scenario(ctx, listener, port, recv_dir, S_VALID_META_EXPECT_ERR, "m-exists.bin",
                 0, SECNET_FILE_ASYNC_FAILED, SECNET_ERR_EXISTS, 1, 0);
    {
        FILE *f = fopen((snprintf(p, sizeof(p), "%s/m-exists.bin", recv_dir), p), "rb");
        char buf[8] = {0};
        assert(f != NULL);
        assert(fread(buf, 1, 4, f) == 4);
        assert(strcmp(buf, "keep") == 0);
        fclose(f);
        remove(p);
    }

    /* META stage: cancelled during negotiation. */
    run_scenario(ctx, listener, port, recv_dir, S_HOLD_OPEN, "m-cancel.bin",
                 1, SECNET_FILE_ASYNC_CANCELLED, SECNET_ERR_CANCELLED, 0, 0);

    /* META stage: pause/resume during negotiation preserves NEGOTIATING. */
    run_scenario(ctx, listener, port, recv_dir, S_HOLD_OPEN, "m-pause.bin",
                 2, SECNET_FILE_ASYNC_CANCELLED, SECNET_ERR_CANCELLED, 0, 0);

    /* FIN stage: hash mismatch removes .part and never publishes. */
    run_scenario(ctx, listener, port, recv_dir, S_FULL_BAD_HASH, "fin-bad.bin",
                 0, SECNET_FILE_ASYNC_FAILED, SECNET_ERR_INTEGRITY, 0, 0);
    assert(!path_exists((snprintf(p, sizeof(p), "%s/fin-bad.bin.part", recv_dir), p)));
    assert(!path_exists((snprintf(p, sizeof(p), "%s/fin-bad.bin", recv_dir), p)));

    /* FIN stage: final ACK lost (peer closes right after FIN). The receiver
     * has verified and published, and reports COMPLETED even though the ACK
     * write failed; the .part is gone and the destination is exact. */
    run_scenario(ctx, listener, port, recv_dir, S_FULL_GOOD_HASH_THEN_CLOSE,
                 "fin-lostack.bin", 0, SECNET_FILE_ASYNC_COMPLETED, SECNET_OK, 0, 0);
    {
        FILE *f;
        uint8_t buf[1000];
        assert((f = fopen((snprintf(p, sizeof(p), "%s/fin-lostack.bin", recv_dir), p), "rb")) != NULL);
        assert(fread(buf, 1, 1000, f) == 1000);
        assert(fgetc(f) == EOF);
        fclose(f);
        for (size_t i = 0; i < 1000; i++) {
            assert(buf[i] == (unsigned char)((i * 37u + 11u) & 0xffu));
        }
    }

    /* META stage: partial header then disconnect. */
    run_scenario(ctx, listener, port, recv_dir, S_PARTIAL_META, "m-partial.bin",
                 0, SECNET_FILE_ASYNC_FAILED, SECNET_ERR_IO, 0, 0);

    /* META stage: stale .part larger than declared total must be rejected
     * without publishing or trusting the stale bytes. */
    run_scenario(ctx, listener, port, recv_dir, S_VALID_META_EXPECT_ERR,
                 "m-stale.bin", 0, SECNET_FILE_ASYNC_FAILED,
                 SECNET_ERR_INVALID_STATE, 0, 2000);
    assert(!path_exists((snprintf(p, sizeof(p), "%s/m-stale.bin.part", recv_dir), p)));
    assert(!path_exists((snprintf(p, sizeof(p), "%s/m-stale.bin", recv_dir), p)));

    /* FIN stage: partial FIN payload then disconnect -> no publish, .part kept
     * for a later resume. */
    run_scenario(ctx, listener, port, recv_dir, S_PARTIAL_FIN, "fin-partial.bin",
                 0, SECNET_FILE_ASYNC_FAILED, SECNET_ERR_IO, 0, 0);
    assert(!path_exists((snprintf(p, sizeof(p), "%s/fin-partial.bin", recv_dir), p)));
    assert(path_exists((snprintf(p, sizeof(p), "%s/fin-partial.bin.part", recv_dir), p)));

    secnet_listener_close(listener);
    secnet_destroy(ctx);
    {
        const char *names[] = {
            "m-close.bin", "m-malformed.bin", "m-cancel.bin", "m-pause.bin",
            "m-partial.bin", "m-stale.bin", "fin-bad.bin", "fin-lostack.bin",
            "fin-partial.bin"
        };
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
            snprintf(p, sizeof(p), "%s/%s", recv_dir, names[i]);
            remove(p);
            snprintf(p, sizeof(p), "%s/%s.part", recv_dir, names[i]);
            remove(p);
        }
    }
    rmdir(recv_dir);
    printf("Async META/FIN failure handling OK\n");
    return 0;
}
