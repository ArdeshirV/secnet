#define _POSIX_C_SOURCE 200809L
#include <secnet/secnet.h>

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifdef _WIN32
#include <windows.h>
#endif

#ifdef __linux__
#include <ifaddrs.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#ifndef IFF_UP
#define IFF_UP 0x1
#endif
#endif

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static uint64_t now_ms(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
#endif
}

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

static void usage(FILE *out) {
    fprintf(out,
        "Usage: secnet <command> [options]\n"
        "\n"
        "Commands:\n"
        "  version\n"
        "      Show library version, ABI and build capabilities.\n"
        "  interfaces\n"
        "      List local IPv4/IPv6 interface addresses.\n"
        "  listen --port N --cert PEM --key PEM [--bind IP] [--ca PEM]\n"
        "         [--recv-dir DIR] [--message TEXT] [--seconds N]\n"
        "         [--relay HOST --relay-port N --room R [--relay-auth SECRET | --relay-auth-env VAR]]\n"
        "         [--expect-message]\n"
        "      Accept one TLS 1.3 connection, print peer fingerprint, optionally\n"
        "      print received frame text, receive a file into --recv-dir, send\n"
        "      --message, then exit.\n"
        "  connect --host IP --port N --ca PEM [--sni NAME] [--pin HEX]\n"
        "          [--message TEXT] [--send-file PATH] [--seconds N]\n"
        "          [--relay HOST --relay-port N --room R [--relay-auth SECRET | --relay-auth-env VAR]]\n"
        "          [--expect-message]\n"
        "      Connect with TLS 1.3, verify peer/pin, print fingerprint, send\n"
        "      --message and/or --send-file, then close.\n"
        "  discover --peer-id ID [--port N] [--service-port N] [--seconds N]\n"
        "      Advertise and list LAN peers via IPv4 UDP broadcast.\n"
        "  relay --port N [--bind IP] [--auth SECRET | --auth-env VAR] [--seconds N]\n"
        "      Run an opaque pairing relay (TLS stays end-to-end).\n"
        "  help\n"
        "      Show this help.\n"
        "\n"
        "Exit codes: 0 success, 1 operation failed, 2 usage error.\n");
}

static int parse_u32(const char *s, uint32_t min, uint32_t max, uint32_t *out) {
    char *end = NULL;
    long v;

    if (s == NULL || out == NULL || s[0] == '\0' || s[0] == '-') {
        return -1;
    }
    errno = 0;
    v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < (long)min ||
        v > (long)max) {
        return -1;
    }
    *out = (uint32_t)v;
    return 0;
}

static int has_flag(int argc, char **argv, const char *name) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], name) == 0) {
            return 1;
        }
    }
    return 0;
}

static const char *secret_from_env(const char *var) {
    const char *v;
    if (var == NULL || var[0] == '\0') {
        return NULL;
    }
    v = getenv(var);
    return (v != NULL && v[0] != '\0') ? v : NULL;
}

static const char *arg_value(int argc, char **argv, const char *name) {
    for (int i = 1; i + 1 < argc; i++) {
        if (strcmp(argv[i], name) == 0) {
            return argv[i + 1];
        }
    }
    return NULL;
}

static void on_io(void *ud, secnet_status_t st, size_t n) {
    int *calls = (int *)ud;
    (void)st; (void)n;
    (*calls)++;
}

static int wait_established(secnet_context_t *ctx, secnet_session_t *s,
                            int seconds) {
    int iters = seconds > 0 ? seconds * 100 : 1000;
    for (int i = 0; i < iters && !g_stop; i++) {
        if (secnet_session_get_state(s) == (secnet_status_t)SECNET_SESSION_ESTABLISHED) {
            return 0;
        }
        secnet_context_poll(ctx, 10);
        sleep_ms(1);
    }
    return -1;
}

static secnet_tls_context_t *make_tls(secnet_tls_mode_t mode,
                                      const char *ca, const char *cert,
                                      const char *key, const char *pin,
                                      const char *require_ca) {
    secnet_tls_config_t tc;
    secnet_tls_context_t *out = NULL;
    secnet_tls_config_init(&tc);
    tc.mode = mode;
    tc.ca_file = ca;
    tc.cert_file = cert;
    tc.key_file = key;
    tc.pinned_fingerprint = pin;
    if (require_ca != NULL) {
        tc.ca_file = require_ca;
        tc.require_client_cert = 1;
    }
    if (secnet_tls_context_create(&tc, &out) != SECNET_OK) {
        return NULL;
    }
    return out;
}

static int cmd_version(void) {
    printf("secnet %s (abi %u)\n", secnet_version(), (unsigned)secnet_abi_version());
    printf("tls: %s\n",
#ifdef SECNET_WITH_TLS
           "1.3 (OpenSSL 3.x, TLS 1.3 only)"
#else
           "disabled"
#endif
    );
#ifdef SECNET_WITH_TLS
    printf("features: tcp framing async tls13 mtls fingerprint-pin peer session "
           "transfer file-sha256 discovery relay-auth cli\n");
#else
    printf("features: tcp framing async peer session "
           "transfer file-sha256 discovery relay-auth cli\n");
#endif
    return 0;
}

static int cmd_interfaces(void) {
#ifdef __linux__
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0) {
        fprintf(stderr, "secnet: getifaddrs failed: %s\n", strerror(errno));
        return 1;
    }
    for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
        char buf[INET6_ADDRSTRLEN];
        if (ifa->ifa_addr == NULL) {
            continue;
        }
        if (ifa->ifa_addr->sa_family == AF_INET) {
            struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
            if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf)) != NULL) {
                printf("%-16s %-40s %s\n", ifa->ifa_name, buf,
                       (ifa->ifa_flags & IFF_UP) ? "up" : "down");
            }
        } else if (ifa->ifa_addr->sa_family == AF_INET6) {
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ifa->ifa_addr;
            if (inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf)) != NULL) {
                printf("%-16s %-40s %s\n", ifa->ifa_name, buf,
                       (ifa->ifa_flags & IFF_UP) ? "up" : "down");
            }
        }
    }
    freeifaddrs(ifap);
    return 0;
#else
    printf("interface listing is supported on Linux\n");
    return 0;
#endif
}

static int cmd_listen(int argc, char **argv) {
    const char *port_s = arg_value(argc, argv, "--port");
    const char *cert = arg_value(argc, argv, "--cert");
    const char *key = arg_value(argc, argv, "--key");
    const char *bind = arg_value(argc, argv, "--bind");
    const char *ca = arg_value(argc, argv, "--ca");
    const char *recv_dir = arg_value(argc, argv, "--recv-dir");
    const char *message = arg_value(argc, argv, "--message");
    const char *sec_s = arg_value(argc, argv, "--seconds");
    const char *relay_host = arg_value(argc, argv, "--relay");
    const char *relay_port_s = arg_value(argc, argv, "--relay-port");
    const char *room = arg_value(argc, argv, "--room");
    const char *relay_auth = arg_value(argc, argv, "--relay-auth");
    const char *relay_auth_env = arg_value(argc, argv, "--relay-auth-env");
    int expect_message = has_flag(argc, argv, "--expect-message");
    int seconds;
    uint32_t port_v = 0, sec_v = 0;
    uint16_t port;
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_endpoint_t ep;
    secnet_listener_t *listener = NULL;
    secnet_connection_t *conn = NULL;
    secnet_peer_t *peer = NULL;
    secnet_session_t *session = NULL;
    secnet_tls_context_t *sctx;
    secnet_operation_t *op = NULL;
    int calls = 0;
    secnet_status_t st;

    if (cert == NULL || key == NULL) {
        fprintf(stderr, "secnet: listen requires --cert --key\n");
        return 2;
    }
    if (relay_auth == NULL && relay_auth_env != NULL) {
        relay_auth = secret_from_env(relay_auth_env);
        if (relay_auth == NULL) {
            fprintf(stderr, "secnet: --relay-auth-env variable not set\n");
            return 2;
        }
    }
    if (relay_host != NULL) {
        if (relay_port_s == NULL || room == NULL) {
            fprintf(stderr, "secnet: --relay requires --relay-port and --room\n");
            return 2;
        }
        if (parse_u32(relay_port_s, 1, 65535, &port_v) != 0) {
            fprintf(stderr, "secnet: invalid relay port\n");
            return 2;
        }
    } else {
        if (port_s == NULL) {
            fprintf(stderr, "secnet: listen requires --port --cert --key\n");
            return 2;
        }
        if (parse_u32(port_s, 1, 65535, &port_v) != 0) {
            fprintf(stderr, "secnet: invalid --port\n");
            return 2;
        }
    }
    port = (uint16_t)port_v;
    if (sec_s != NULL && parse_u32(sec_s, 1, 3600, &sec_v) != 0) {
        fprintf(stderr, "secnet: invalid --seconds\n");
        return 2;
    }
    seconds = sec_s ? (int)sec_v : 30;
    sctx = make_tls(SECNET_TLS_SERVER, NULL, cert, key, NULL, ca);
    if (sctx == NULL) {
        fprintf(stderr, "secnet: cannot create TLS server context\n");
        return 1;
    }
    secnet_config_init(&cfg);
    if (secnet_create(&cfg, &ctx) != SECNET_OK || secnet_start(ctx) != SECNET_OK) {
        fprintf(stderr, "secnet: context init failed\n");
        secnet_tls_context_destroy(sctx);
        return 1;
    }
    memset(&ep, 0, sizeof(ep));
    snprintf(ep.host, sizeof(ep.host), "%s", bind != NULL ? bind : "0.0.0.0");
    ep.port = port;
    if (relay_host != NULL) {
        secnet_endpoint_t rep;
        memset(&rep, 0, sizeof(rep));
        snprintf(rep.host, sizeof(rep.host), "%s", relay_host);
        rep.port = port;
        printf("connecting to relay %s:%u room %s\n", relay_host,
               (unsigned)port, room);
        fflush(stdout);
        if (relay_auth != NULL) {
            st = secnet_connection_connect_relay_auth(ctx, &rep, room, relay_auth,
                                                      (uint32_t)seconds * 1000u, &conn);
        } else {
            st = secnet_connection_connect_relay(ctx, &rep, room,
                                                 (uint32_t)seconds * 1000u, &conn);
        }
        if (st != SECNET_OK) {
            fprintf(stderr, "secnet: relay connect failed: %s\n", secnet_status_string(st));
            secnet_tls_context_destroy(sctx);
            secnet_destroy(ctx);
            return 1;
        }
    } else {
        st = secnet_listen(ctx, &ep, 8, &listener);
        if (st != SECNET_OK) {
            fprintf(stderr, "secnet: listen failed: %s\n", secnet_status_string(st));
            secnet_tls_context_destroy(sctx);
            secnet_destroy(ctx);
            return 1;
        }
        printf("listening on %s:%u (TLS 1.3)\n", ep.host, (unsigned)port);
        fflush(stdout);

        {
            uint64_t deadline = now_ms() + (uint64_t)seconds * 1000u;
            st = SECNET_ERR_TIMEOUT;
            while (!g_stop && now_ms() < deadline) {
                uint64_t now = now_ms();
                uint32_t slice = (uint32_t)((deadline - now) > 200u ? 200u : (deadline - now));
                st = secnet_listener_accept(listener, slice, &conn);
                if (st != SECNET_ERR_TIMEOUT) {
                    break;
                }
            }
        }
        if (st != SECNET_OK) {
            if (!g_stop) {
                fprintf(stderr, "secnet: accept failed: %s\n", secnet_status_string(st));
            }
            secnet_listener_close(listener);
            secnet_tls_context_destroy(sctx);
            secnet_destroy(ctx);
            return g_stop ? 0 : 1;
        }
    }
    memset(&ep, 0, sizeof(ep));
    snprintf(ep.host, sizeof(ep.host), "%s", bind != NULL ? bind : "127.0.0.1");
    ep.port = port;
    if (secnet_peer_create(ctx, &ep, &peer) != SECNET_OK ||
        secnet_peer_set_connection(peer, conn) != SECNET_OK ||
        secnet_peer_set_tls_context(peer, sctx) != SECNET_OK ||
        secnet_session_create(ctx, peer, &session) != SECNET_OK ||
        secnet_session_establish(session, (uint32_t)seconds * 1000u, on_io, &calls, &op) != SECNET_OK ||
        wait_established(ctx, session, seconds) != 0) {
        fprintf(stderr, "secnet: TLS/session establish failed\n");
        secnet_connection_close(conn);
        if (listener != NULL) secnet_listener_close(listener);
        secnet_tls_context_destroy(sctx);
        secnet_destroy(ctx);
        return 1;
    }
    printf("session established\n");

    {
        secnet_peer_info_t pinfo;
        secnet_status_t fpst = secnet_connection_tls_peer_fingerprint(conn, pinfo.cert_fingerprint, sizeof(pinfo.cert_fingerprint));
        if (fpst == SECNET_OK) {
            printf("peer fingerprint: %s\n", pinfo.cert_fingerprint);
        } else {
            printf("peer fingerprint: (none; server-auth-only connection)\n");
        }
        fflush(stdout);
    }

    if (expect_message) {
        char msg_buf[4096];
        size_t mlen = 0;
        st = secnet_connection_recv_message(conn, msg_buf, sizeof(msg_buf) - 1,
                                            (uint32_t)seconds * 1000u, &mlen);
        if (st == SECNET_OK && mlen > 0) {
            msg_buf[mlen] = '\0';
            printf("message: %s\n", msg_buf);
        } else if (st != SECNET_OK && st != SECNET_ERR_TIMEOUT) {
            fprintf(stderr, "secnet: message receive failed: %s\n", secnet_status_string(st));
        }
        fflush(stdout);
    }

    if (recv_dir != NULL) {
        secnet_file_config_t fc;
        secnet_file_transfer_t *ft = NULL;
        secnet_file_info_t info;
        secnet_file_config_init(&fc);
        fc.role = SECNET_FILE_RECEIVER;
        fc.path = recv_dir;
        fc.timeout_ms = (uint32_t)seconds * 1000u;
        st = secnet_file_create(ctx, session, &fc, &ft);
        if (st == SECNET_OK) {
            st = secnet_file_run(ft);
        }
        if (st != SECNET_OK) {
            fprintf(stderr, "secnet: file receive failed: %s\n", secnet_status_string(st));
            return 1;
        }
        if (secnet_file_get_info(ft, &info) == SECNET_OK) {
            printf("received file: %s (%llu bytes, sha256 %s)\n", info.name,
                   (unsigned long long)info.total_size, info.sha256);
        }
        secnet_file_destroy(ft);
        fflush(stdout);
    }

    if (message != NULL) {
        st = secnet_connection_send_message(conn, message, strlen(message),
                                           (uint32_t)seconds * 1000u);
        if (st != SECNET_OK) {
            fprintf(stderr, "secnet: send message failed: %s\n", secnet_status_string(st));
        } else {
            printf("message sent\n");
        }
        fflush(stdout);
    }

    {
        int close_calls = 0;
        secnet_session_close(session, 3000, on_io, &close_calls, &op);
        for (int i = 0; i < 500 && close_calls == 0; i++) {
            secnet_context_poll(ctx, 10);
            sleep_ms(1);
        }
    }
    secnet_session_destroy(session);
    secnet_connection_close(conn);
    secnet_peer_destroy(peer);
    secnet_tls_context_destroy(sctx);
    if (listener != NULL) {
        secnet_listener_close(listener);
    }
    secnet_destroy(ctx);
    return 0;
}

static int cmd_connect(int argc, char **argv) {
    const char *host = arg_value(argc, argv, "--host");
    const char *port_s = arg_value(argc, argv, "--port");
    const char *ca = arg_value(argc, argv, "--ca");
    const char *sni = arg_value(argc, argv, "--sni");
    const char *pin = arg_value(argc, argv, "--pin");
    const char *message = arg_value(argc, argv, "--message");
    const char *send_file = arg_value(argc, argv, "--send-file");
    const char *sec_s = arg_value(argc, argv, "--seconds");
    const char *relay_host = arg_value(argc, argv, "--relay");
    const char *relay_port_s = arg_value(argc, argv, "--relay-port");
    const char *room = arg_value(argc, argv, "--room");
    const char *relay_auth = arg_value(argc, argv, "--relay-auth");
    const char *relay_auth_env = arg_value(argc, argv, "--relay-auth-env");
    int expect_message = has_flag(argc, argv, "--expect-message");
    int seconds;
    uint32_t port_v = 0, sec_v = 0;
    uint16_t port;
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_endpoint_t ep;
    secnet_connection_t *conn = NULL;
    secnet_peer_t *peer = NULL;
    secnet_session_t *session = NULL;
    secnet_tls_context_t *cctx;
    secnet_operation_t *op = NULL;
    int calls = 0;
    secnet_status_t st;

    if (ca == NULL) {
        fprintf(stderr, "secnet: connect requires --ca\n");
        return 2;
    }
    if (relay_auth == NULL && relay_auth_env != NULL) {
        relay_auth = secret_from_env(relay_auth_env);
        if (relay_auth == NULL) {
            fprintf(stderr, "secnet: --relay-auth-env variable not set\n");
            return 2;
        }
    }
    if (relay_host != NULL) {
        if (relay_port_s == NULL || room == NULL) {
            fprintf(stderr, "secnet: --relay requires --relay-port and --room\n");
            return 2;
        }
        if (parse_u32(relay_port_s, 1, 65535, &port_v) != 0) {
            fprintf(stderr, "secnet: invalid relay port\n");
            return 2;
        }
    } else {
        if (host == NULL || port_s == NULL) {
            fprintf(stderr, "secnet: connect requires --host --port --ca\n");
            return 2;
        }
        if (parse_u32(port_s, 1, 65535, &port_v) != 0) {
            fprintf(stderr, "secnet: invalid --port\n");
            return 2;
        }
    }
    port = (uint16_t)port_v;
    if (sec_s != NULL && parse_u32(sec_s, 1, 3600, &sec_v) != 0) {
        fprintf(stderr, "secnet: invalid --seconds\n");
        return 2;
    }
    seconds = sec_s ? (int)sec_v : 15;
    cctx = make_tls(SECNET_TLS_CLIENT, ca, NULL, NULL, pin, NULL);
    if (cctx == NULL) {
        fprintf(stderr, "secnet: cannot create TLS client context\n");
        return 1;
    }
    secnet_config_init(&cfg);
    if (secnet_create(&cfg, &ctx) != SECNET_OK || secnet_start(ctx) != SECNET_OK) {
        fprintf(stderr, "secnet: context init failed\n");
        secnet_tls_context_destroy(cctx);
        return 1;
    }
    memset(&ep, 0, sizeof(ep));
    snprintf(ep.host, sizeof(ep.host), "%s", sni != NULL ? sni : (host != NULL ? host : relay_host));
    ep.port = port;
    if (relay_host != NULL) {
        secnet_endpoint_t rep;
        memset(&rep, 0, sizeof(rep));
        snprintf(rep.host, sizeof(rep.host), "%s", relay_host);
        rep.port = port;
        printf("connecting via relay %s:%u room %s\n", relay_host,
               (unsigned)port, room);
        fflush(stdout);
        if (relay_auth != NULL) {
            st = secnet_connection_connect_relay_auth(ctx, &rep, room, relay_auth,
                                                      (uint32_t)seconds * 1000u, &conn);
        } else {
            st = secnet_connection_connect_relay(ctx, &rep, room,
                                                 (uint32_t)seconds * 1000u, &conn);
        }
    } else {
        secnet_endpoint_t cep = ep;
        snprintf(cep.host, sizeof(cep.host), "%s", host);
        st = secnet_connect(ctx, &cep, (uint32_t)seconds * 1000u, &conn);
    }
    if (st != SECNET_OK) {
        fprintf(stderr, "secnet: connect failed: %s\n", secnet_status_string(st));
        secnet_tls_context_destroy(cctx);
        secnet_destroy(ctx);
        return 1;
    }
    if (secnet_peer_create(ctx, &ep, &peer) != SECNET_OK ||
        secnet_peer_set_connection(peer, conn) != SECNET_OK ||
        secnet_peer_set_tls_context(peer, cctx) != SECNET_OK ||
        secnet_session_create(ctx, peer, &session) != SECNET_OK ||
        secnet_session_establish(session, (uint32_t)seconds * 1000u, on_io, &calls, &op) != SECNET_OK ||
        wait_established(ctx, session, seconds) != 0) {
        fprintf(stderr, "secnet: TLS/session establish failed\n");
        secnet_connection_close(conn);
        secnet_tls_context_destroy(cctx);
        secnet_destroy(ctx);
        return 1;
    }
    printf("session established (TLS 1.3)\n");
    {
        char fp[65];
        if (secnet_connection_tls_peer_fingerprint(conn, fp, sizeof(fp)) == SECNET_OK) {
            printf("peer fingerprint: %s\n", fp);
        }
        fflush(stdout);
    }

    if (message != NULL) {
        st = secnet_connection_send_message(conn, message, strlen(message),
                                           (uint32_t)seconds * 1000u);
        if (st != SECNET_OK) {
            fprintf(stderr, "secnet: send message failed: %s\n", secnet_status_string(st));
            return 1;
        }
        printf("message sent\n");
        fflush(stdout);
    }
    if (send_file != NULL) {
        secnet_file_config_t fc;
        secnet_file_transfer_t *ft = NULL;
        secnet_file_info_t info;
        secnet_file_config_init(&fc);
        fc.role = SECNET_FILE_SENDER;
        fc.path = send_file;
        fc.timeout_ms = (uint32_t)seconds * 1000u;
        st = secnet_file_create(ctx, session, &fc, &ft);
        if (st == SECNET_OK) {
            st = secnet_file_run(ft);
        }
        if (st != SECNET_OK) {
            fprintf(stderr, "secnet: file send failed: %s\n", secnet_status_string(st));
            return 1;
        }
        if (secnet_file_get_info(ft, &info) == SECNET_OK) {
            printf("sent file: %s (%llu bytes, sha256 %s)\n", info.name,
                   (unsigned long long)info.total_size, info.sha256);
        }
        secnet_file_destroy(ft);
        fflush(stdout);
    }

    if (expect_message) {
        char msg_buf[4096];
        size_t mlen = 0;
        st = secnet_connection_recv_message(conn, msg_buf, sizeof(msg_buf) - 1,
                                            (uint32_t)seconds * 1000u, &mlen);
        if (st == SECNET_OK && mlen > 0) {
            msg_buf[mlen] = '\0';
            printf("message: %s\n", msg_buf);
        } else if (st != SECNET_OK && st != SECNET_ERR_TIMEOUT) {
            fprintf(stderr, "secnet: message receive failed: %s\n", secnet_status_string(st));
        }
        fflush(stdout);
    }

    {
        int close_calls = 0;
        secnet_session_close(session, 3000, on_io, &close_calls, &op);
        for (int i = 0; i < 500 && close_calls == 0; i++) {
            secnet_context_poll(ctx, 10);
            sleep_ms(1);
        }
    }
    secnet_session_destroy(session);
    secnet_connection_close(conn);
    secnet_peer_destroy(peer);
    secnet_tls_context_destroy(cctx);
    secnet_destroy(ctx);
    return 0;
}

static int cmd_discover(int argc, char **argv) {
    const char *peer_id = arg_value(argc, argv, "--peer-id");
    const char *port_s = arg_value(argc, argv, "--port");
    const char *svc_s = arg_value(argc, argv, "--service-port");
    const char *sec_s = arg_value(argc, argv, "--seconds");
    uint32_t port_v = SECNET_DISCOVERY_DEFAULT_PORT;
    uint32_t svc_v = SECNET_DISCOVERY_DEFAULT_PORT;
    uint32_t sec_v = 5;
    int seconds;
    uint16_t port;
    uint16_t svc;
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_discovery_config_t dc;
    secnet_discovery_t *d = NULL;

    if (peer_id == NULL) {
        fprintf(stderr, "secnet: discover requires --peer-id\n");
        return 2;
    }
    if ((port_s != NULL && parse_u32(port_s, 1, 65535, &port_v) != 0) ||
        (svc_s != NULL && parse_u32(svc_s, 1, 65535, &svc_v) != 0) ||
        (sec_s != NULL && parse_u32(sec_s, 1, 3600, &sec_v) != 0)) {
        fprintf(stderr, "secnet: invalid numeric option\n");
        return 2;
    }
    port = (uint16_t)port_v;
    svc = (uint16_t)svc_v;
    seconds = (int)sec_v;
    secnet_config_init(&cfg);
    if (secnet_create(&cfg, &ctx) != SECNET_OK || secnet_start(ctx) != SECNET_OK) {
        fprintf(stderr, "secnet: context init failed\n");
        return 1;
    }
    secnet_discovery_config_init(&dc);
    dc.discovery_port = port;
    dc.service_port = svc;
    dc.peer_id = peer_id;
    if (secnet_discovery_start(ctx, &dc, NULL, NULL, &d) != SECNET_OK) {
        fprintf(stderr, "secnet: discovery start failed\n");
        secnet_destroy(ctx);
        return 1;
    }
    printf("discovering as %s on udp/%u (service port %u)\n", peer_id,
           (unsigned)port, (unsigned)svc);
    fflush(stdout);
    for (int i = 0; i < seconds * 10 && !g_stop; i++) {
        secnet_discovered_peer_t peers[SECNET_DISCOVERY_MAX_PEERS];
        size_t count = 0;
        secnet_discovery_poll(d, 100);
        if (secnet_discovery_get_peers(d, peers, SECNET_DISCOVERY_MAX_PEERS, &count) == SECNET_OK) {
            for (size_t k = 0; k < count; k++) {
                printf("peer %s %s:%u\n", peers[k].peer_id,
                       peers[k].endpoint.host, (unsigned)peers[k].endpoint.port);
            }
            if (count > 0) {
                fflush(stdout);
            }
        }
    }
    secnet_discovery_stop(d);
    secnet_destroy(ctx);
    return 0;
}

static int cmd_relay(int argc, char **argv) {
    const char *port_s = arg_value(argc, argv, "--port");
    const char *bind = arg_value(argc, argv, "--bind");
    const char *auth = arg_value(argc, argv, "--auth");
    const char *auth_env = arg_value(argc, argv, "--auth-env");
    const char *sec_s = arg_value(argc, argv, "--seconds");
    uint32_t port_v = 47900;
    uint32_t sec_v = 60;
    int seconds;
    uint16_t port;
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_relay_config_t rc;
    secnet_relay_t *relay = NULL;

    if ((port_s != NULL && parse_u32(port_s, 1, 65535, &port_v) != 0) ||
        (sec_s != NULL && parse_u32(sec_s, 1, 3600, &sec_v) != 0)) {
        fprintf(stderr, "secnet: invalid numeric option\n");
        return 2;
    }
    if (auth == NULL && auth_env != NULL) {
        auth = secret_from_env(auth_env);
        if (auth == NULL) {
            fprintf(stderr, "secnet: --auth-env variable not set\n");
            return 2;
        }
    }
    port = (uint16_t)port_v;
    seconds = (int)sec_v;
    secnet_config_init(&cfg);
    if (secnet_create(&cfg, &ctx) != SECNET_OK || secnet_start(ctx) != SECNET_OK) {
        fprintf(stderr, "secnet: context init failed\n");
        return 1;
    }
    secnet_relay_config_init(&rc);
    rc.bind_host = bind != NULL ? bind : "0.0.0.0";
    rc.port = port;
    rc.auth_secret = auth;
    if (secnet_relay_start(ctx, &rc, &relay) != SECNET_OK) {
        fprintf(stderr, "secnet: relay start failed\n");
        secnet_destroy(ctx);
        return 1;
    }
    printf("relay listening on %s:%u (auth: %s)\n", rc.bind_host, (unsigned)port,
           auth != NULL ? "hmac-sha256 room secret" : "none (legacy)");
    fflush(stdout);
    for (int i = 0; i < seconds * 20 && !g_stop; i++) {
        secnet_relay_poll(relay, 50);
    }
    secnet_relay_stop(relay);
    secnet_destroy(ctx);
    return 0;
}

int main(int argc, char **argv) {
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
#ifdef SIGPIPE
    signal(SIGPIPE, SIG_IGN);
#endif
    if (argc < 2) {
        usage(stderr);
        return 2;
    }
    if (strcmp(argv[1], "help") == 0 || strcmp(argv[1], "--help") == 0 ||
        strcmp(argv[1], "-h") == 0) {
        usage(stdout);
        return 0;
    }
    if (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "version") == 0) {
        return cmd_version();
    }
    if (strcmp(argv[1], "interfaces") == 0) {
        return cmd_interfaces();
    }
    if (strcmp(argv[1], "listen") == 0) {
        return cmd_listen(argc - 1, argv + 1);
    }
    if (strcmp(argv[1], "connect") == 0) {
        return cmd_connect(argc - 1, argv + 1);
    }
    if (strcmp(argv[1], "discover") == 0) {
        return cmd_discover(argc - 1, argv + 1);
    }
    if (strcmp(argv[1], "relay") == 0) {
        return cmd_relay(argc - 1, argv + 1);
    }
    fprintf(stderr, "secnet: unknown command '%s'\n", argv[1]);
    usage(stderr);
    return 2;
}
