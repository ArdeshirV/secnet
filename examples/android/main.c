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

#ifdef __ANDROID__
#include <android/log.h>
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "secnet", __VA_ARGS__)
#else
#define LOGI(...) do { printf(__VA_ARGS__); printf("\n"); } while (0)
#endif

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

int secnet_android_self_check(const char *work_dir) {
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_listener_t *l;
    secnet_endpoint_t ep;
    secnet_connection_t *client = NULL, *server = NULL;
    uint16_t port = 0;
    char buf[32];
    size_t got = 0;
    (void)work_dir;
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
    return secnet_android_self_check(argc > 1 ? argv[1] : "/tmp");
}
#endif
