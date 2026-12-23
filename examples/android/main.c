/* Minimal libsecnet integration for Android.
 *
 * Build with the NDK toolchain:
 *   cmake -S examples/android -B build-android-app \
 *     -DCMAKE_TOOLCHAIN_FILE=$NDK/build/cmake/android.toolchain.cmake \
 *     -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-24 \
 *     -DSECNET_SOURCE_DIR=<secnet checkout>
 *
 * Permissions/documented platform requirements:
 *  - INTERNET permission is required for TCP/UDP sockets.
 *  - Multicast discovery requires a multicast lock held by the app
 *    (WifiManager.MulticastLock) and, on Android 13+, NEARBY_WIFI_DEVICES for
 *    Wi-Fi related APIs; the library itself only opens sockets.
 *  - Use the app's cache/files directory (e.g. Context.getFilesDir()) as the
 *    file-transfer path; scoped storage restricts arbitrary paths.
 *  - Sockets/sessions are not preserved across process death; recreate them
 *    after activity recreation or background termination.
 */
#include <secnet/secnet.h>

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>

#ifdef __ANDROID__
#include <android/log.h>
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "secnet", __VA_ARGS__)
#else
#define LOGI(...) do { printf(__VA_ARGS__); printf("\n"); } while (0)
#endif

static void android_dummy_cb(void *ud, secnet_status_t st, size_t n) {
    (void)ud;
    (void)st;
    (void)n;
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

#ifdef SECNET_ANDROID_TLS
int secnet_android_self_check(const char *work_dir, const char *cert_dir) {
#else
int secnet_android_self_check(const char *work_dir) {
#endif
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_listener_t *l;
    secnet_endpoint_t ep;
    secnet_connection_t *client = NULL, *server = NULL;
    uint16_t port = 0;
    char buf[32];
    size_t got = 0;
#ifdef SECNET_ANDROID_TLS
    (void)cert_dir;
#else
    (void)work_dir;
#endif
    secnet_config_init(&cfg);
    if (secnet_create(&cfg, &ctx) != SECNET_OK || secnet_start(ctx) != SECNET_OK) {
        return 1;
    }
    l = open_listener(ctx, &port);
    if (l == NULL) {
        secnet_destroy(ctx);
        return 2;
    }
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    ep.port = port;
    if (secnet_connect(ctx, &ep, 2000, &client) != SECNET_OK ||
        secnet_listener_accept(l, 2000, &server) != SECNET_OK) {
        secnet_listener_close(l);
        secnet_destroy(ctx);
        return 3;
    }
    if (secnet_connection_send_message(client, "android", 7, 2000) != SECNET_OK ||
        secnet_connection_recv_message(server, buf, sizeof(buf), 2000, &got) != SECNET_OK ||
        got != 7 || memcmp(buf, "android", 7) != 0) {
        return 4;
    }
    secnet_connection_close(client);
    secnet_connection_close(server);
    secnet_listener_close(l);

    /* IPv6 loopback TCP messaging (::1) */
    {
        secnet_listener_t *l6 = NULL;
        secnet_endpoint_t ep6;
        secnet_connection_t *c6 = NULL, *s6 = NULL;
        memset(&ep6, 0, sizeof(ep6));
        strcpy(ep6.host, "::1");
        for (uint32_t p = 51200; p < 65535; p++) {
            l6 = NULL;
            ep6.port = (uint16_t)p;
            if (secnet_listen(ctx, &ep6, 8, &l6) == SECNET_OK) {
                break;
            }
        }
        if (l6 == NULL || secnet_connect(ctx, &ep6, 2000, &c6) != SECNET_OK ||
            secnet_listener_accept(l6, 2000, &s6) != SECNET_OK) {
            secnet_destroy(ctx);
            return 5;
        }
        if (secnet_connection_send_message(c6, "v6", 2, 2000) != SECNET_OK ||
            secnet_connection_recv_message(s6, buf, sizeof(buf), 2000, &got) != SECNET_OK ||
            got != 2 || memcmp(buf, "v6", 2) != 0) {
            return 6;
        }
        secnet_connection_close(c6);
        secnet_connection_close(s6);
        secnet_listener_close(l6);
    }

    /* IPv4 LAN discovery over loopback (two announcement receivers on one
     * context; Linux-kernel Android delivers broadcast to both). */
    {
        secnet_discovery_t *da = NULL, *db = NULL;
        secnet_discovery_config_t dc;
        secnet_discovered_peer_t peers[4];
        size_t count = 0;
        uint16_t dport = 47839;
        secnet_discovery_config_init(&dc);
        dc.peer_id = "android-a";
        dc.service_port = 5201;
        dc.announce_interval_ms = 50;
        {
            secnet_status_t dst = SECNET_ERR_INVALID_STATE;
            for (uint16_t p = 47839; p < 47939; p++) {
                dc.discovery_port = p;
                dst = secnet_discovery_start(ctx, &dc, NULL, NULL, &da);
                if (dst == SECNET_OK) {
                    dport = p;
                    break;
                }
            }
            if (dst != SECNET_OK) {
                secnet_destroy(ctx);
                return 7;
            }
        }
        secnet_discovery_config_init(&dc);
        dc.peer_id = "android-b";
        dc.service_port = 5202;
        dc.discovery_port = dport;
        dc.announce_interval_ms = 50;
        if (secnet_discovery_start(ctx, &dc, NULL, NULL, &db) != SECNET_OK) {
            return 8;
        }
        for (int i = 0; i < 50; i++) {
            if (secnet_discovery_announce(da) != SECNET_OK) {
                return 9;
            }
            if (secnet_discovery_poll(da, 10) != SECNET_OK ||
                secnet_discovery_poll(db, 10) != SECNET_OK) {
                return 10;
            }
            if (secnet_discovery_get_peers(db, peers, 4, &count) != SECNET_OK) {
                return 11;
            }
            if (count >= 1) {
                break;
            }
        }
        if (count < 1) {
            return 12;
        }
        secnet_discovery_stop(da);
        secnet_discovery_stop(db);
    }

#ifdef SECNET_ANDROID_TLS
    if (work_dir != NULL && cert_dir != NULL) {
        secnet_listener_t *lt = NULL;
        secnet_endpoint_t ept;
        secnet_connection_t *ct = NULL, *st = NULL;
        secnet_peer_t *cpeer = NULL, *speer = NULL;
        secnet_session_t *csess = NULL, *ssess = NULL;
        secnet_tls_context_t *ctls = NULL, *stls = NULL;
        secnet_tls_config_t tc;
        secnet_operation_t *op = NULL;
        char ca[512], cert[512], key[512];
        char send_dir[600], recv_dir[600];
        char src[700], dst[700];
        FILE *f;
        secnet_file_config_t fc;
        secnet_file_transfer_t *tx = NULL, *rx = NULL;
        secnet_file_async_state_t ts = SECNET_FILE_ASYNC_CREATED;
        secnet_file_async_state_t rs = SECNET_FILE_ASYNC_CREATED;
        secnet_file_info_t tinfo, rinfo;
        int paused = 0;

        memset(&ept, 0, sizeof(ept));
        strcpy(ept.host, "127.0.0.1");
        for (uint32_t p = 51200; p < 65535; p++) {
            lt = NULL;
            ept.port = (uint16_t)p;
            if (secnet_listen(ctx, &ept, 8, &lt) == SECNET_OK) {
                break;
            }
        }
        if (lt == NULL || secnet_connect(ctx, &ept, 2000, &ct) != SECNET_OK ||
            secnet_listener_accept(lt, 2000, &st) != SECNET_OK) {
            return 20;
        }
        snprintf(ca, sizeof(ca), "%s/ca.pem", cert_dir);
        snprintf(cert, sizeof(cert), "%s/server.pem", cert_dir);
        snprintf(key, sizeof(key), "%s/server.key", cert_dir);
        secnet_tls_config_init(&tc);
        tc.mode = SECNET_TLS_CLIENT;
        tc.ca_file = ca;
        if (secnet_tls_context_create(&tc, &ctls) != SECNET_OK) {
            return 21;
        }
        secnet_tls_config_init(&tc);
        tc.mode = SECNET_TLS_SERVER;
        tc.cert_file = cert;
        tc.key_file = key;
        if (secnet_tls_context_create(&tc, &stls) != SECNET_OK) {
            return 22;
        }
        {
            secnet_status_t e1 = secnet_peer_create(ctx, &ept, &cpeer);
            secnet_status_t e2 = e1 == SECNET_OK ? secnet_peer_set_connection(cpeer, ct) : e1;
            secnet_status_t e3 = e2 == SECNET_OK ? secnet_peer_set_tls_context(cpeer, ctls) : e2;
            secnet_status_t e4 = e3 == SECNET_OK ? secnet_session_create(ctx, cpeer, &csess) : e3;
            secnet_status_t e5 = e4 == SECNET_OK ? secnet_peer_create(ctx, &ept, &speer) : e4;
            secnet_status_t e6 = e5 == SECNET_OK ? secnet_peer_set_connection(speer, st) : e5;
            secnet_status_t e7 = e6 == SECNET_OK ? secnet_peer_set_tls_context(speer, stls) : e6;
            secnet_status_t e8 = e7 == SECNET_OK ? secnet_session_create(ctx, speer, &ssess) : e7;
            secnet_status_t e9 = e8 == SECNET_OK ? secnet_session_establish(csess, 3000, android_dummy_cb, NULL, &op) : e8;
            secnet_status_t e10 = e9 == SECNET_OK ? secnet_session_establish(ssess, 3000, android_dummy_cb, NULL, &op) : e9;
            if (e10 != SECNET_OK) {
                return 23;
            }
        }
        for (int i = 0; i < 2000; i++) {
            if (secnet_session_get_state(csess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED &&
                secnet_session_get_state(ssess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED) {
                break;
            }
            secnet_context_poll(ctx, 5);
            usleep(1000);
        }
        if (secnet_session_get_state(csess) != (secnet_status_t)SECNET_SESSION_ESTABLISHED ||
            secnet_session_get_state(ssess) != (secnet_status_t)SECNET_SESSION_ESTABLISHED ||
            !secnet_connection_tls_established(ct) || !secnet_connection_tls_established(st)) {
            return 24;
        }
        {
            secnet_peer_info_t pinfo;
            if (secnet_peer_get_info(cpeer, &pinfo) != SECNET_OK ||
                !pinfo.authenticated || strlen(pinfo.cert_fingerprint) != 64) {
                return 25;
            }
        }
        snprintf(send_dir, sizeof(send_dir), "%s/send", work_dir);
        snprintf(recv_dir, sizeof(recv_dir), "%s/recv", work_dir);
        (void)mkdir(send_dir, 0700);
        (void)mkdir(recv_dir, 0700);
        snprintf(src, sizeof(src), "%s/android_tls.bin", send_dir);
        snprintf(dst, sizeof(dst), "%s/android_tls.bin", recv_dir);
        f = fopen(src, "wb");
        if (f == NULL) {
            return 26;
        }
        for (int i = 0; i < 4096; i++) {
            fputc((int)((i * 29u + 3u) & 0xffu), f);
        }
        fclose(f);
        remove(dst);
        secnet_file_config_init(&fc);
        fc.role = SECNET_FILE_SENDER;
        fc.path = src;
        fc.chunk_size = 1024;
        fc.timeout_ms = 5000;
        if (secnet_file_create(ctx, ssess, &fc, &tx) != SECNET_OK) {
            return 27;
        }
        secnet_file_config_init(&fc);
        fc.role = SECNET_FILE_RECEIVER;
        fc.path = recv_dir;
        fc.chunk_size = 1024;
        fc.timeout_ms = 5000;
        if (secnet_file_create(ctx, csess, &fc, &rx) != SECNET_OK) {
            return 28;
        }
        if (secnet_file_start_async(tx) != SECNET_OK ||
            secnet_file_start_async(rx) != SECNET_OK) {
            return 29;
        }
        for (int i = 0; i < 3000; i++) {
            ts = secnet_file_async_state_of(tx);
            rs = secnet_file_async_state_of(rx);
            if (ts == SECNET_FILE_ASYNC_COMPLETED && rs == SECNET_FILE_ASYNC_COMPLETED) {
                break;
            }
            if (ts == SECNET_FILE_ASYNC_FAILED || ts == SECNET_FILE_ASYNC_CANCELLED ||
                rs == SECNET_FILE_ASYNC_FAILED || rs == SECNET_FILE_ASYNC_CANCELLED) {
                break;
            }
            {
                secnet_status_t tst = secnet_file_poll_async(tx, 2);
                if (tst != SECNET_OK &&
                    secnet_file_async_state_of(tx) != SECNET_FILE_ASYNC_COMPLETED) {
                    return 30;
                }
            }
            {
                secnet_status_t rst = secnet_file_poll_async(rx, 2);
                if (rst != SECNET_OK &&
                    secnet_file_async_state_of(rx) != SECNET_FILE_ASYNC_COMPLETED) {
                    return 31;
                }
            }
            if (!paused && secnet_file_async_state_of(tx) == SECNET_FILE_ASYNC_ACTIVE) {
                if (secnet_file_pause_async(tx) != SECNET_OK) {
                    return 32;
                }
                (void)secnet_file_poll_async(tx, 2);
                if (secnet_file_resume_async(tx) != SECNET_OK) {
                    return 33;
                }
                paused = 1;
            }
        }
        if (secnet_file_async_state_of(tx) != SECNET_FILE_ASYNC_COMPLETED ||
            secnet_file_async_state_of(rx) != SECNET_FILE_ASYNC_COMPLETED ||
            secnet_file_get_info(tx, &tinfo) != SECNET_OK ||
            secnet_file_get_info(rx, &rinfo) != SECNET_OK ||
            tinfo.transferred != 4096 || rinfo.transferred != 4096 ||
            strcmp(tinfo.sha256, rinfo.sha256) != 0) {
            return 34;
        }
        {
            FILE *chk = fopen(dst, "rb");
            int n = 0, c;
            if (chk == NULL) {
                return 35;
            }
            while ((c = fgetc(chk)) != EOF) {
                if (c != (int)((n * 29u + 3u) & 0xffu)) {
                    fclose(chk);
                    return 36;
                }
                n++;
            }
            fclose(chk);
            if (n != 4096) {
                return 37;
            }
        }
        secnet_file_destroy(tx);
        secnet_file_destroy(rx);
        remove(src);
        remove(dst);
        secnet_connection_close(ct);
        secnet_connection_close(st);
        secnet_session_destroy(csess);
        secnet_session_destroy(ssess);
        secnet_peer_destroy(cpeer);
        secnet_peer_destroy(speer);
        secnet_tls_context_destroy(ctls);
        secnet_tls_context_destroy(stls);
        secnet_listener_close(lt);
    }
#endif
    /* TLS session/file transfer requires an OpenSSL 3 build for Android; see
     * docs/PLATFORM_SUPPORT.md. This example validates TCP (IPv4/IPv6),
     * messaging, IPv4 discovery and the library ABI/version in an Android
     * process. */
    secnet_destroy(ctx);
    LOGI("libsecnet Android self-check OK (version %s, abi %u)",
         secnet_version(), (unsigned)secnet_abi_version());
    return 0;
}

#if defined(__ANDROID__) && !defined(SECNET_ANDROID_CONSOLE)
#include <android/log.h>
__attribute__((constructor)) static void secnet_android_init(void) {
    /* Apps should call secnet_android_self_check(app_files_dir) explicitly;
     * this constructor only reports the linked version. */
    LOGI("libsecnet %s (abi %u) loaded", secnet_version(), (unsigned)secnet_abi_version());
}
#else
int main(int argc, char **argv) {
#ifdef SECNET_ANDROID_TLS
    return secnet_android_self_check(argc > 1 ? argv[1] : "/tmp",
                                     argc > 2 ? argv[2] : NULL);
#else
    return secnet_android_self_check(argc > 1 ? argv[1] : "/tmp");
#endif
}
#endif
