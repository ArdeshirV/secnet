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

#define F_META   0x03u
#define F_RESUME 0x04u
#define F_DATA   0x05u
#define F_FIN    0x06u
#define F_ERR    0x07u

static void dummy_cb(void *ud, secnet_status_t st, size_t n) {
    (void)ud; (void)st; (void)n;
}

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[7 - i] = (uint8_t)(v >> (i * 8));
}
static uint64_t get64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

static void make_temp_dir(char *out, size_t cap) {
#ifdef _WIN32
    static unsigned counter;
    char tmp[MAX_PATH];
    DWORD n = GetTempPathA(sizeof(tmp), tmp);
    assert(n > 0 && n < sizeof(tmp));
    snprintf(out, cap, "%s\\secnet_apf_%lu_%u", tmp,
             (unsigned long)GetCurrentProcessId(), counter++);
    assert(CreateDirectoryA(out, NULL) != 0 ||
           GetLastError() == ERROR_ALREADY_EXISTS);
#else
    snprintf(out, cap, "/tmp/secnet_apf_XXXXXX");
    assert(mkdtemp(out) != NULL);
#endif
}

static void cleanup_temp_dir(const char *dir) {
#ifdef _WIN32
    RemoveDirectoryA(dir);
#else
    rmdir(dir);
#endif
}

static int path_exists(const char *p) {
    FILE *f = fopen(p, "rb");
    if (f == NULL) {
        return 0;
    }
    fclose(f);
    return 1;
}

static void fill_pattern(uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        buf[i] = (unsigned char)((i * 37u + 11u) & 0xffu);
    }
}

/* SHA-256 of fill_pattern(1000): 57799de80e3dd6e2ac4d40c41a150d1662f7f87d0d994776a2fdc37c39b0ea4e */
static const char g_good_hex[] =
    "57799de80e3dd6e2ac4d40c41a150d1662f7f87d0d994776a2fdc37c39b0ea4e";

static void hex_to_raw(const char *hex, uint8_t *out) {
    for (size_t i = 0; i < 32; i++) {
        unsigned v = 0;
        assert(sscanf(hex + i * 2, "%2x", &v) == 1);
        out[i] = (uint8_t)v;
    }
}

typedef struct harness {
    secnet_context_t *ctx;
    secnet_listener_t *listener;
    secnet_connection_t *client;
    secnet_connection_t *server;
    secnet_peer_t *cpeer;
    secnet_peer_t *speer;
    secnet_session_t *csess;
    secnet_session_t *ssess;
    secnet_tls_context_t *ctls;
    secnet_tls_context_t *stls;
    uint16_t port;
} harness_t;

static void harness_up(harness_t *h, const char *cert_dir) {
    secnet_config_t cfg;
    secnet_endpoint_t ep;
    secnet_tls_config_t tc;
    secnet_operation_t *op = NULL;
    char ca[600], cert[600], key[600];

    memset(h, 0, sizeof(*h));
    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &h->ctx) == SECNET_OK);
    assert(secnet_start(h->ctx) == SECNET_OK);
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    for (uint32_t p = 51500; p < 65535; p++) {
        secnet_listener_t *l = NULL;
        ep.port = (uint16_t)p;
        if (secnet_listen(h->ctx, &ep, 8, &l) == SECNET_OK) {
            h->listener = l;
            h->port = (uint16_t)p;
            break;
        }
    }
    assert(h->listener != NULL);
    assert(secnet_connect(h->ctx, &ep, 2000, &h->client) == SECNET_OK);
    assert(secnet_listener_accept(h->listener, 2000, &h->server) == SECNET_OK);
    snprintf(ca, sizeof(ca), "%s/ca.pem", cert_dir);
    snprintf(cert, sizeof(cert), "%s/server.pem", cert_dir);
    snprintf(key, sizeof(key), "%s/server.key", cert_dir);
    secnet_tls_config_init(&tc);
    tc.mode = SECNET_TLS_CLIENT;
    tc.ca_file = ca;
    assert(secnet_tls_context_create(&tc, &h->ctls) == SECNET_OK);
    secnet_tls_config_init(&tc);
    tc.mode = SECNET_TLS_SERVER;
    tc.cert_file = cert;
    tc.key_file = key;
    assert(secnet_tls_context_create(&tc, &h->stls) == SECNET_OK);
    assert(secnet_peer_create(h->ctx, &ep, &h->cpeer) == SECNET_OK);
    assert(secnet_peer_set_connection(h->cpeer, h->client) == SECNET_OK);
    assert(secnet_peer_set_tls_context(h->cpeer, h->ctls) == SECNET_OK);
    assert(secnet_session_create(h->ctx, h->cpeer, &h->csess) == SECNET_OK);
    assert(secnet_peer_create(h->ctx, &ep, &h->speer) == SECNET_OK);
    assert(secnet_peer_set_connection(h->speer, h->server) == SECNET_OK);
    assert(secnet_peer_set_tls_context(h->speer, h->stls) == SECNET_OK);
    assert(secnet_session_create(h->ctx, h->speer, &h->ssess) == SECNET_OK);
    assert(secnet_session_establish(h->csess, 3000, dummy_cb, NULL, &op) == SECNET_OK);
    assert(secnet_session_establish(h->ssess, 3000, dummy_cb, NULL, &op) == SECNET_OK);
    for (int i = 0; i < 3000; i++) {
        if (secnet_session_get_state(h->csess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED &&
            secnet_session_get_state(h->ssess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED) {
            break;
        }
        secnet_context_poll(h->ctx, 5);
        secnet_test_sleep_ms(1);
    }
    assert(secnet_session_get_state(h->csess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);
    assert(secnet_session_get_state(h->ssess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);
}

static void harness_down(harness_t *h) {
    secnet_connection_close(h->client);
    secnet_connection_close(h->server);
    secnet_session_destroy(h->csess);
    secnet_session_destroy(h->ssess);
    secnet_peer_destroy(h->cpeer);
    secnet_peer_destroy(h->speer);
    secnet_tls_context_destroy(h->ctls);
    secnet_tls_context_destroy(h->stls);
    secnet_listener_close(h->listener);
    secnet_destroy(h->ctx);
}

static secnet_file_transfer_t *start_receiver(harness_t *h, const char *dir,
                                              uint64_t max_size) {
    secnet_file_config_t fc;
    secnet_file_transfer_t *rx = NULL;
    secnet_file_config_init(&fc);
    fc.role = SECNET_FILE_RECEIVER;
    fc.path = dir;
    fc.chunk_size = 1024;
    fc.timeout_ms = 2000;
    fc.max_size = max_size;
    assert(secnet_file_create(h->ctx, h->ssess, &fc, &rx) == SECNET_OK);
    assert(secnet_file_start_async(rx) == SECNET_OK);
    return rx;
}

static void send_meta(harness_t *h, const char *name, uint64_t total,
                      uint16_t declared_name_len) {
    uint8_t meta[10 + 256];
    size_t sent = 0;
    size_t nlen = strlen(name);
    put16(meta, declared_name_len);
    put64(meta + 2, total);
    memcpy(meta + 10, name, nlen);
    assert(secnet_connection_send_frame(h->client, F_META, meta,
                                        (uint32_t)(10 + nlen), 2000,
                                        &sent) == SECNET_OK);
}

static void expect_err_from_peer(harness_t *h) {
    uint8_t rx[64];
    secnet_frame_header_t hdr;
    uint32_t plen = 0;
    assert(secnet_connection_recv_frame(h->client, rx, sizeof(rx), 2000,
                                        &hdr, &plen) == SECNET_OK);
    assert(hdr.flags == F_ERR && plen == 4);
}

static void send_data(harness_t *h, uint64_t offset, size_t len) {
    uint8_t payload[8 + 1024];
    size_t sent = 0;
    assert(len <= 1024);
    put64(payload, offset);
    fill_pattern(payload + 8, len);
    assert(secnet_connection_send_frame(h->client, F_DATA, payload,
                                        (uint32_t)(8 + len), 2000,
                                        &sent) == SECNET_OK);
}

static void send_fin(harness_t *h, uint64_t total, const char *hex) {
    uint8_t fin[8 + 32];
    uint8_t raw[32];
    size_t sent = 0;
    put64(fin, total);
    hex_to_raw(hex, raw);
    memcpy(fin + 8, raw, 32);
    assert(secnet_connection_send_frame(h->client, F_FIN, fin,
                                        (uint32_t)sizeof(fin), 2000,
                                        &sent) == SECNET_OK);
}

static void drive_until_state(secnet_file_transfer_t *rx,
                              secnet_file_async_state_t target) {
    for (int i = 0; i < 100; i++) {
        if (secnet_file_async_state_of(rx) == target) {
            if (target == SECNET_FILE_ASYNC_ACTIVE) {
                (void)secnet_file_poll_async(rx, 10); /* flush queued RESUME */
            }
            return;
        }
        (void)secnet_file_poll_async(rx, 10);
    }
    assert(secnet_file_async_state_of(rx) == target);
}

static void read_resume(harness_t *h, uint64_t expected_offset) {
    uint8_t rx[64];
    secnet_frame_header_t hdr;
    uint32_t plen = 0;
    assert(secnet_connection_recv_frame(h->client, rx, sizeof(rx), 2000,
                                        &hdr, &plen) == SECNET_OK);
    assert(hdr.flags == F_RESUME && plen == 8);
    assert(get64(rx) == expected_offset);
}

static secnet_file_async_state_t poll_to(secnet_file_transfer_t *rx,
                                         secnet_file_async_state_t target,
                                         secnet_status_t *last) {
    *last = SECNET_OK;
    for (int i = 0; i < 500; i++) {
        secnet_file_async_state_t s = secnet_file_async_state_of(rx);
        if (s == target || s == SECNET_FILE_ASYNC_FAILED ||
            s == SECNET_FILE_ASYNC_CANCELLED || s == SECNET_FILE_ASYNC_COMPLETED) {
            return s;
        }
        *last = secnet_file_poll_async(rx, 10);
        if (*last != SECNET_OK) {
            return secnet_file_async_state_of(rx);
        }
    }
    return secnet_file_async_state_of(rx);
}

int main(int argc, char **argv) {
    const char *cert_dir = argc > 1 ? argv[1] : "";
    char dir[700];
    char dest[900], part[900];

    if (cert_dir[0] == '\0') {
        printf("file_async_portable: no cert dir, skipped\n");
        return 0;
    }
    make_temp_dir(dir, sizeof(dir));

    /* 1. Malformed META (name_len mismatch) -> FAILED INVALID_ARGUMENT + ERR. */
    {
        harness_t h;
        secnet_file_transfer_t *rx;
        secnet_status_t last = SECNET_OK;
        harness_up(&h, cert_dir);
        rx = start_receiver(&h, dir, SECNET_FILE_DEFAULT_MAX_SIZE);
        send_meta(&h, "mal.bin", 1000, 200);
        secnet_file_async_state_t s = poll_to(rx, SECNET_FILE_ASYNC_FAILED, &last);
        assert(s == SECNET_FILE_ASYNC_FAILED);
        assert(last == SECNET_ERR_INVALID_ARGUMENT);
        expect_err_from_peer(&h);
        snprintf(dest, sizeof(dest), "%s/mal.bin", dir);
        assert(!path_exists(dest));
        assert(secnet_file_destroy(rx) == SECNET_OK);
        harness_down(&h);
    }
    /* 2. Hash mismatch FIN -> FAILED INTEGRITY, no publish, .part removed. */
    {
        harness_t h;
        secnet_file_transfer_t *rx;
        secnet_status_t last = SECNET_OK;
        harness_up(&h, cert_dir);
        rx = start_receiver(&h, dir, SECNET_FILE_DEFAULT_MAX_SIZE);
        send_meta(&h, "bad.bin", 1000, 7);
        drive_until_state(rx, SECNET_FILE_ASYNC_ACTIVE);
        read_resume(&h, 0);
        send_data(&h, 0, 1000);
        send_fin(&h, 1000, "0000000000000000000000000000000000000000000000000000000000000000");
        secnet_file_async_state_t s = poll_to(rx, SECNET_FILE_ASYNC_FAILED, &last);
        assert(s == SECNET_FILE_ASYNC_FAILED);
        assert(last == SECNET_ERR_INTEGRITY);
        expect_err_from_peer(&h);
        snprintf(dest, sizeof(dest), "%s/bad.bin", dir);
        assert(!path_exists(dest));
        snprintf(part, sizeof(part), "%s/bad.bin.part", dir);
        assert(!path_exists(part));
        assert(secnet_file_destroy(rx) == SECNET_OK);
        harness_down(&h);
    }
    /* 3. Cancel during VERIFYING -> CANCELLED, no publish. */
    {
        harness_t h;
        secnet_file_transfer_t *rx;
        secnet_status_t last = SECNET_OK;
        harness_up(&h, cert_dir);
        rx = start_receiver(&h, dir, SECNET_FILE_DEFAULT_MAX_SIZE);
        send_meta(&h, "can.bin", 1000, 7);
        assert(secnet_file_poll_async(rx, 10) == SECNET_OK);
        drive_until_state(rx, SECNET_FILE_ASYNC_ACTIVE);
        read_resume(&h, 0);
        send_data(&h, 0, 1000);
        send_fin(&h, 1000, g_good_hex);
        /* Drive until VERIFYING (FIN received) */
        {
            secnet_file_async_state_t s = poll_to(rx, SECNET_FILE_ASYNC_VERIFYING, &last);
            assert(s == SECNET_FILE_ASYNC_VERIFYING);
        }
        assert(secnet_file_cancel(rx) == SECNET_OK);
        assert(secnet_file_poll_async(rx, 10) == SECNET_ERR_CANCELLED);
        assert(secnet_file_async_state_of(rx) == SECNET_FILE_ASYNC_CANCELLED);
        snprintf(dest, sizeof(dest), "%s/can.bin", dir);
        assert(!path_exists(dest));
        assert(secnet_file_destroy(rx) == SECNET_OK);
        harness_down(&h);
    }
    /* 4. Valid transfer completes (hash matches) and publishes exact bytes. */
    {
        harness_t h;
        secnet_file_transfer_t *rx;
        secnet_status_t last = SECNET_OK;
        uint8_t expected[1000], got[1000];
        FILE *f;
        harness_up(&h, cert_dir);
        rx = start_receiver(&h, dir, SECNET_FILE_DEFAULT_MAX_SIZE);
        send_meta(&h, "good.bin", 1000, 8);
        assert(secnet_file_poll_async(rx, 10) == SECNET_OK);
        drive_until_state(rx, SECNET_FILE_ASYNC_ACTIVE);
        read_resume(&h, 0);
        send_data(&h, 0, 1000);
        send_fin(&h, 1000, g_good_hex);
        secnet_file_async_state_t s = poll_to(rx, SECNET_FILE_ASYNC_COMPLETED, &last);
        assert(s == SECNET_FILE_ASYNC_COMPLETED);
        {
            uint8_t rxbuf[64];
            secnet_frame_header_t hdr;
            uint32_t plen = 0;
            assert(secnet_connection_recv_frame(h.client, rxbuf, sizeof(rxbuf),
                                                2000, &hdr, &plen) == SECNET_OK);
            assert(hdr.flags == F_FIN && plen == 8);
        }
        snprintf(dest, sizeof(dest), "%s/good.bin", dir);
        f = fopen(dest, "rb");
        assert(f != NULL);
        assert(fread(got, 1, 1000, f) == 1000);
        assert(fgetc(f) == EOF);
        fclose(f);
        fill_pattern(expected, 1000);
        assert(memcmp(expected, got, 1000) == 0);
        {
            secnet_file_info_t info;
            assert(secnet_file_get_info(rx, &info) == SECNET_OK);
            assert(info.completed == 1 && info.transferred == 1000);
            assert(strcmp(info.sha256, g_good_hex) == 0);
        }
        assert(secnet_file_destroy(rx) == SECNET_OK);
        harness_down(&h);
        remove(dest);
    }
    cleanup_temp_dir(dir);
    printf("Portable async file failure handling OK\n");
    return 0;
}
