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
    /* TLS session/file transfer requires an OpenSSL 3 build for Android; see
     * docs/PLATFORM_SUPPORT.md. This minimal example validates TCP + messaging
     * and the library ABI/version in an Android process. */
    secnet_connection_close(client);
    secnet_connection_close(server);
    secnet_listener_close(l);
    secnet_destroy(ctx);
    LOGI("libsecnet Android self-check OK (version %s)", secnet_version());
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
