#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#endif
#include "secnet/secnet.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

static void sleep_ms(unsigned ms) {
#ifdef _WIN32
    Sleep(ms);
#else
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    nanosleep(&ts, NULL);
#endif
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

static void wait_session(secnet_context_t *ctx, secnet_session_t *s) {
    for (int i = 0; i < 3000; i++) {
        if (secnet_session_get_state(s) == (secnet_status_t)SECNET_SESSION_ESTABLISHED) {
            return;
        }
        secnet_context_poll(ctx, 5);
        sleep_ms(1);
    }
    assert(secnet_session_get_state(s) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);
}

static void temp_dir(char *out, size_t cap) {
#ifdef _WIN32
    char tmp[MAX_PATH];
    DWORD n = GetTempPathA(sizeof(tmp), tmp);
    assert(n > 0 && n < sizeof(tmp));
    static unsigned counter;
    snprintf(out, cap, "%s\\secnet_port_%lu_%llu_%u", tmp,
             (unsigned long)GetCurrentProcessId(),
             (unsigned long long)GetTickCount64(), counter++);
    assert(CreateDirectoryA(out, NULL) != 0 || GetLastError() == ERROR_ALREADY_EXISTS);
#else
    snprintf(out, cap, "/tmp/secnet_port_XXXXXX");
    assert(mkdtemp(out) != NULL);
#endif
}

static void cleanup_dir(const char *dir, const char *file) {
    char p[1024];
    snprintf(p, sizeof(p), "%s/%s", dir, file);
    remove(p);
#ifdef _WIN32
    /* also try backslash form */
    snprintf(p, sizeof(p), "%s\\%s", dir, file);
    remove(p);
    RemoveDirectoryA(dir);
#else
    rmdir(dir);
#endif
}

int main(int argc, char **argv) {
    const char *cert_dir = argc > 1 ? argv[1] : "";
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_listener_t *listener;
    secnet_endpoint_t ep;
    secnet_connection_t *client = NULL, *server = NULL;
    uint16_t port = 0;
    char msg[64];
    size_t got = 0;

    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    listener = open_listener(ctx, &port);
    assert(listener != NULL);
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    ep.port = port;

    /* 1. Plain TCP connection pair and messaging. */
    assert(secnet_connect(ctx, &ep, 2000, &client) == SECNET_OK);
    assert(secnet_listener_accept(listener, 2000, &server) == SECNET_OK);
    assert(secnet_connection_send_message(client, "portable", 8, 2000) == SECNET_OK);
    assert(secnet_connection_recv_message(server, msg, sizeof(msg), 2000, &got) == SECNET_OK);
    assert(got == 8 && memcmp(msg, "portable", 8) == 0);
    assert(secnet_connection_send_message(server, "reply", 5, 2000) == SECNET_OK);
    assert(secnet_connection_recv_message(client, msg, sizeof(msg), 2000, &got) == SECNET_OK);
    assert(got == 5 && memcmp(msg, "reply", 5) == 0);
    secnet_connection_close(client);
    secnet_connection_close(server);

    /* 1b. IPv6 TCP connection pair and messaging (::1). */
    {
        secnet_listener_t *l6 = NULL;
        secnet_endpoint_t ep6;
        secnet_connection_t *c6 = NULL, *s6 = NULL;
        uint16_t p6 = 0;
        memset(&ep6, 0, sizeof(ep6));
        strcpy(ep6.host, "::1");
        for (uint32_t p = 51100; p < 65535; p++) {
            l6 = NULL;
            ep6.port = (uint16_t)p;
            if (secnet_listen(ctx, &ep6, 8, &l6) == SECNET_OK) {
                p6 = (uint16_t)p;
                break;
            }
        }
        if (l6 != NULL) {
            assert(secnet_connect(ctx, &ep6, 2000, &c6) == SECNET_OK);
            assert(secnet_listener_accept(l6, 2000, &s6) == SECNET_OK);
            assert(secnet_connection_send_message(c6, "v6", 2, 2000) == SECNET_OK);
            assert(secnet_connection_recv_message(s6, msg, sizeof(msg), 2000, &got) == SECNET_OK);
            assert(got == 2 && memcmp(msg, "v6", 2) == 0);
            secnet_connection_close(c6);
            secnet_connection_close(s6);
            secnet_listener_close(l6);
        } else {
            printf("note: IPv6 loopback listener unavailable; skipped\n");
        }
        (void)p6;
    }

    if (cert_dir[0] != '\0') {
        /* 2. TLS 1.3 session pair in one context, then async file transfer. */
        secnet_peer_t *cpeer = NULL, *speer = NULL;
        secnet_session_t *csess = NULL, *ssess = NULL;
        secnet_tls_context_t *ctls = NULL, *stls = NULL;
        secnet_tls_config_t tc;
        secnet_operation_t *op = NULL;
        char ca[600], cert[600], key[600];
        char src_dir[700], dst_dir[700];
        char src[900], dst[900], payload[8192];
        FILE *f;
        secnet_file_config_t fc;
        secnet_file_transfer_t *tx = NULL, *rx = NULL;
        secnet_file_async_state_t ts, rs;
        int paused = 0;

        assert(secnet_connect(ctx, &ep, 2000, &client) == SECNET_OK);
        assert(secnet_listener_accept(listener, 2000, &server) == SECNET_OK);
        snprintf(ca, sizeof(ca), "%s/ca.pem", cert_dir);
        snprintf(cert, sizeof(cert), "%s/server.pem", cert_dir);
        snprintf(key, sizeof(key), "%s/server.key", cert_dir);
        secnet_tls_config_init(&tc);
        tc.mode = SECNET_TLS_CLIENT;
        tc.ca_file = ca;
        assert(secnet_tls_context_create(&tc, &ctls) == SECNET_OK);
        secnet_tls_config_init(&tc);
        tc.mode = SECNET_TLS_SERVER;
        tc.cert_file = cert;
        tc.key_file = key;
        assert(secnet_tls_context_create(&tc, &stls) == SECNET_OK);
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
        wait_session(ctx, csess);
        wait_session(ctx, ssess);
        assert(secnet_connection_tls_established(client) == 1);
        assert(secnet_connection_tls_established(server) == 1);

        temp_dir(src_dir, sizeof(src_dir));
        temp_dir(dst_dir, sizeof(dst_dir));
        snprintf(src, sizeof(src), "%s/demo.bin", src_dir);
        snprintf(dst, sizeof(dst), "%s/demo.bin", dst_dir);
        for (size_t i = 0; i < sizeof(payload); i++) {
            payload[i] = (char)((i * 31u + 17u) & 0xffu);
        }
        f = fopen(src, "wb");
        assert(f != NULL);
        assert(fwrite(payload, 1, sizeof(payload), f) == sizeof(payload));
        fclose(f);

        secnet_file_config_init(&fc);
        fc.role = SECNET_FILE_SENDER;
        fc.path = src;
        fc.chunk_size = 1024;
        fc.timeout_ms = 5000;
        assert(secnet_file_create(ctx, csess, &fc, &tx) == SECNET_OK);
        secnet_file_config_init(&fc);
        fc.role = SECNET_FILE_RECEIVER;
        fc.path = dst_dir;
        fc.chunk_size = 1024;
        fc.timeout_ms = 5000;
        assert(secnet_file_create(ctx, ssess, &fc, &rx) == SECNET_OK);
        assert(secnet_file_start_async(tx) == SECNET_OK);
        assert(secnet_file_start_async(rx) == SECNET_OK);
        ts = secnet_file_async_state_of(tx);
        rs = secnet_file_async_state_of(rx);
        for (int i = 0; i < 5000 &&
             (ts != SECNET_FILE_ASYNC_COMPLETED || rs != SECNET_FILE_ASYNC_COMPLETED); i++) {
            secnet_status_t st;
            st = secnet_file_poll_async(tx, 2);
            if (st != SECNET_OK) {
                break;
            }
            st = secnet_file_poll_async(rx, 2);
            if (st != SECNET_OK) {
                break;
            }
            ts = secnet_file_async_state_of(tx);
            rs = secnet_file_async_state_of(rx);
            if (!paused && ts == SECNET_FILE_ASYNC_ACTIVE &&
                rs == SECNET_FILE_ASYNC_ACTIVE) {
                assert(secnet_file_pause_async(tx) == SECNET_OK);
                assert(secnet_file_poll_async(tx, 2) == SECNET_OK);
                assert(secnet_file_resume_async(tx) == SECNET_OK);
                paused = 1;
            }
        }
        assert(ts == SECNET_FILE_ASYNC_COMPLETED);
        assert(rs == SECNET_FILE_ASYNC_COMPLETED);
        {
            secnet_file_info_t info;
            assert(secnet_file_get_info(tx, &info) == SECNET_OK);
            assert(info.completed == 1 && info.transferred == sizeof(payload));
            assert(secnet_file_get_info(rx, &info) == SECNET_OK);
            assert(info.completed == 1 && info.transferred == sizeof(payload));
            assert(strlen(info.sha256) == 64);
        }
        {
            char rbuf[8192];
            size_t n;
            f = fopen(dst, "rb");
            assert(f != NULL);
            n = fread(rbuf, 1, sizeof(rbuf), f);
            fclose(f);
            assert(n == sizeof(payload));
            assert(memcmp(rbuf, payload, sizeof(payload)) == 0);
        }
        secnet_file_destroy(tx);
        secnet_file_destroy(rx);
        secnet_connection_close(client);
        secnet_connection_close(server);
        cleanup_dir(src_dir, "demo.bin");
        cleanup_dir(dst_dir, "demo.bin");
        secnet_session_destroy(csess);
        secnet_session_destroy(ssess);
        secnet_peer_destroy(cpeer);
        secnet_peer_destroy(speer);
        secnet_tls_context_destroy(ctls);
        secnet_tls_context_destroy(stls);
        printf("portable TLS async file transfer OK\n");
    }

    secnet_listener_close(listener);
    secnet_destroy(ctx);
    printf("Portable integration OK\n");
    return 0;
}
