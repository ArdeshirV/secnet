#define _POSIX_C_SOURCE 200809L
#include <secnet/secnet.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static void sleep_ms(unsigned ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    nanosleep(&ts, NULL);
}

static void on_io(void *ud, secnet_status_t st, size_t n) {
    int *calls = (int *)ud;
    (void)st; (void)n;
    (*calls)++;
}

static int g_slow_ms = 0;

static void slow_progress_cb(void *ud, uint64_t transferred, uint64_t total) {
    (void)ud; (void)transferred; (void)total;
    if (g_slow_ms > 0) {
        sleep_ms((unsigned)g_slow_ms);
    }
}

static int flag_present(int argc, char **argv, const char *name) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], name) == 0) {
            return 1;
        }
    }
    return 0;
}

static const char *arg_value(int argc, char **argv, const char *name) {
    for (int i = 1; i + 1 < argc; i++) {
        if (strcmp(argv[i], name) == 0) {
            return argv[i + 1];
        }
    }
    return NULL;
}

static secnet_tls_context_t *make_tls(const char *dir, secnet_tls_mode_t mode,
                                      const char *cert, const char *key,
                                      const char *ca, const char *pin,
                                      int require_client_cert) {
    secnet_tls_config_t tc;
    secnet_tls_context_t *out = NULL;
    char ca_buf[512], cert_buf[512], key_buf[512];

    secnet_tls_config_init(&tc);
    tc.mode = mode;
    if (ca != NULL) {
        if (dir != NULL) {
            snprintf(ca_buf, sizeof(ca_buf), "%s/%s", dir, ca);
            tc.ca_file = ca_buf;
        } else {
            tc.ca_file = ca;
        }
    }
    if (cert != NULL) {
        if (dir != NULL) {
            snprintf(cert_buf, sizeof(cert_buf), "%s/%s", dir, cert);
            tc.cert_file = cert_buf;
        } else {
            tc.cert_file = cert;
        }
    }
    if (key != NULL) {
        if (dir != NULL) {
            snprintf(key_buf, sizeof(key_buf), "%s/%s", dir, key);
            tc.key_file = key_buf;
        } else {
            tc.key_file = key;
        }
    }
    tc.pinned_fingerprint = pin;
    tc.require_client_cert = require_client_cert;
    if (secnet_tls_context_create(&tc, &out) != SECNET_OK) {
        return NULL;
    }
    return out;
}

static secnet_listener_t *listen_on(secnet_context_t *ctx, const char *host,
                                    uint16_t *port) {
    secnet_endpoint_t ep;
    secnet_listener_t *l = NULL;

    memset(&ep, 0, sizeof(ep));
    snprintf(ep.host, sizeof(ep.host), "%s", host);
    ep.port = *port;
    if (secnet_listen(ctx, &ep, 8, &l) == SECNET_OK) {
        return l;
    }
    for (uint32_t p = *port; p < (uint32_t)*port + 100u; p++) {
        ep.port = (uint16_t)p;
        if (secnet_listen(ctx, &ep, 8, &l) == SECNET_OK) {
            *port = (uint16_t)p;
            return l;
        }
    }
    return NULL;
}

static int wait_session(secnet_context_t *ctx, secnet_session_t *s) {
    for (int i = 0; i < 1000; i++) {
        if (secnet_session_get_state(s) == (secnet_status_t)SECNET_SESSION_ESTABLISHED) {
            return 0;
        }
        secnet_context_poll(ctx, 10);
        sleep_ms(1);
    }
    return -1;
}

#define XFER_TOTAL (64u * 1024u)
#define XFER_CHUNK (4u * 1024u)

static unsigned char pattern_byte(size_t i) {
    return (unsigned char)((i * 251u + 7u) % 256u);
}

static int run_server(int argc, char **argv) {
    const char *certdir = arg_value(argc, argv, "--certdir");
    const char *outdir = arg_value(argc, argv, "--outdir");
    const char *bundir = arg_value(argc, argv, "--bind");
    const char *mtls_ca = arg_value(argc, argv, "--mtls-ca");
    const char *port_arg = arg_value(argc, argv, "--port");
    const char *bytes_arg = arg_value(argc, argv, "--bytes");
    int async_mode = flag_present(argc, argv, "--async");
    uint16_t port = port_arg != NULL ? (uint16_t)atoi(port_arg) : 47600;
    size_t xfer_bytes = bytes_arg != NULL ? (size_t)strtoull(bytes_arg, NULL, 10) : XFER_TOTAL;
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_listener_t *listener;
    secnet_connection_t *conn = NULL;
    secnet_tls_context_t *sctx;
    secnet_peer_t *peer = NULL;
    secnet_session_t *session = NULL;
    secnet_operation_t *op = NULL;
    secnet_endpoint_t ep;
    int calls = 0;
    secnet_status_t st;
    char dir[512];

    if (certdir == NULL || outdir == NULL) {
        fprintf(stderr, "usage: netcheck server --certdir DIR --outdir DIR [--bind IP] [--port N] [--mtls-ca CA] [--bytes N] [--async]\n");
        return 2;
    }
    if (mkdir(outdir, 0700) != 0 && access(outdir, W_OK) != 0) {
        fprintf(stderr, "cannot create output directory %s\n", outdir);
        return 2;
    }
    sctx = make_tls(certdir, SECNET_TLS_SERVER, "server.pem", "server.key",
                    mtls_ca, NULL, mtls_ca != NULL);
    if (sctx == NULL) {
        fprintf(stderr, "failed to create server TLS context\n");
        return 1;
    }
    secnet_config_init(&cfg);
    if (secnet_create(&cfg, &ctx) != SECNET_OK || secnet_start(ctx) != SECNET_OK) {
        fprintf(stderr, "context init failed\n");
        return 1;
    }
    listener = listen_on(ctx, bundir != NULL ? bundir : "0.0.0.0", &port);
    if (listener == NULL) {
        fprintf(stderr, "listen failed\n");
        return 1;
    }
    printf("LISTENING %u\n", (unsigned)port);
    fflush(stdout);

    if (secnet_listener_accept(listener, 30000, &conn) != SECNET_OK) {
        fprintf(stderr, "accept timed out or failed\n");
        return 1;
    }
    memset(&ep, 0, sizeof(ep));
    snprintf(ep.host, sizeof(ep.host), "%s", bundir != NULL ? bundir : "127.0.0.1");
    ep.port = port;
    if (secnet_peer_create(ctx, &ep, &peer) != SECNET_OK ||
        secnet_peer_set_connection(peer, conn) != SECNET_OK ||
        secnet_peer_set_tls_context(peer, sctx) != SECNET_OK ||
        secnet_session_create(ctx, peer, &session) != SECNET_OK ||
        secnet_session_establish(session, 15000, on_io, &calls, &op) != SECNET_OK ||
        wait_session(ctx, session) != 0) {
        fprintf(stderr, "TLS/session establish failed\n");
        return 1;
    }
    printf("SESSION ESTABLISHED\n");
    fflush(stdout);

    {
        secnet_transfer_t *rx = NULL;
        char buf[XFER_CHUNK];
        size_t total = 0;
        st = secnet_transfer_create(ctx, session, SECNET_XFER_RECEIVER,
                                    (uint64_t)xfer_bytes, XFER_CHUNK, NULL, NULL, &rx);
        if (st != SECNET_OK) {
            fprintf(stderr, "transfer create failed: %d\n", (int)st);
            return 1;
        }
        while (total < xfer_bytes) {
            size_t got = 0;
            st = secnet_transfer_recv(rx, buf, sizeof(buf), 15000, &got);
            if (st != SECNET_OK || got == 0) {
                fprintf(stderr, "transfer recv failed: %d\n", (int)st);
                return 1;
            }
            for (size_t i = 0; i < got; i++) {
                if ((unsigned char)buf[i] != pattern_byte(total + i)) {
                    fprintf(stderr, "transfer content mismatch at %zu\n", total + i);
                    return 1;
                }
            }
            total += got;
        }
        printf("TRANSFER OK (%zu bytes)\n", total);
        fflush(stdout);
        secnet_transfer_destroy(rx);
    }

    {
        secnet_file_config_t fc;
        secnet_file_transfer_t *ft = NULL;
        secnet_file_info_t info;
        secnet_file_config_init(&fc);
        fc.role = SECNET_FILE_RECEIVER;
        fc.path = outdir;
        fc.chunk_size = XFER_CHUNK;
        fc.timeout_ms = 15000;
        st = secnet_file_create(ctx, session, &fc, &ft);
        if (st != SECNET_OK) {
            fprintf(stderr, "file create failed: %d\n", (int)st);
            return 1;
        }
        if (async_mode) {
            int polls = 0;
            st = secnet_file_start_async(ft);
            if (st != SECNET_OK) {
                fprintf(stderr, "file start_async failed: %d\n", (int)st);
                return 1;
            }
            while (secnet_file_async_state_of(ft) != SECNET_FILE_ASYNC_COMPLETED &&
                   secnet_file_async_state_of(ft) != SECNET_FILE_ASYNC_FAILED &&
                   secnet_file_async_state_of(ft) != SECNET_FILE_ASYNC_CANCELLED &&
                   polls < 2000000) {
                st = secnet_file_poll_async(ft, 2);
                if (st != SECNET_OK && st != SECNET_ERR_AGAIN &&
                    st != SECNET_ERR_TIMEOUT) {
                    break;
                }
                polls++;
            }
            if (secnet_file_async_state_of(ft) != SECNET_FILE_ASYNC_COMPLETED) {
                fprintf(stderr, "async file receive failed: state=%d st=%d\n",
                        (int)secnet_file_async_state_of(ft), (int)st);
                return 1;
            }
        } else {
            st = secnet_file_run(ft);
            if (st != SECNET_OK) {
                fprintf(stderr, "file receive failed: %d\n", (int)st);
                return 1;
            }
        }
        if (secnet_file_get_info(ft, &info) != SECNET_OK) {
            fprintf(stderr, "file info failed\n");
            return 1;
        }
        snprintf(dir, sizeof(dir), "%s/%s", outdir, info.name);
        printf("FILE OK (%s, %llu bytes, sha256=%s, mode=%s)\n", dir,
               (unsigned long long)info.total_size, info.sha256,
               async_mode ? "async" : "blocking");
        fflush(stdout);
        secnet_file_destroy(ft);
    }

    {
        secnet_peer_info_t pinfo;
        if (secnet_peer_get_info(peer, &pinfo) == SECNET_OK) {
            printf("PEER authenticated=%d fingerprint=%.16s...\n",
                   pinfo.authenticated, pinfo.cert_fingerprint);
            fflush(stdout);
        }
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
    secnet_listener_close(listener);
    secnet_destroy(ctx);
    printf("SERVER DONE\n");
    return 0;
}

static int run_client(int argc, char **argv) {
    const char *host = arg_value(argc, argv, "--host");
    const char *certdir = arg_value(argc, argv, "--certdir");
    const char *port_arg = arg_value(argc, argv, "--port");
    const char *sni = arg_value(argc, argv, "--sni");
    const char *mtls_cert = arg_value(argc, argv, "--mtls-cert");
    const char *mtls_key = arg_value(argc, argv, "--mtls-key");
    const char *slow_arg = arg_value(argc, argv, "--slow-ms");
    const char *bytes_arg = arg_value(argc, argv, "--bytes");
    const char *cancel_arg = arg_value(argc, argv, "--cancel-after");
    int async_mode = flag_present(argc, argv, "--async");
    int pause_mode = flag_present(argc, argv, "--pause");
    size_t xfer_bytes = bytes_arg != NULL ? (size_t)strtoull(bytes_arg, NULL, 10) : XFER_TOTAL;
    size_t cancel_after = cancel_arg != NULL ? (size_t)strtoull(cancel_arg, NULL, 10) : 0;
    uint16_t port = port_arg != NULL ? (uint16_t)atoi(port_arg) : 47600;
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_connection_t *conn = NULL;
    secnet_tls_context_t *cctx;
    secnet_peer_t *peer = NULL;
    secnet_session_t *session = NULL;
    secnet_operation_t *op = NULL;
    secnet_endpoint_t ep;
    int calls = 0;
    secnet_status_t st;
    char path[256];
    FILE *fp;

    if (host == NULL || certdir == NULL) {
        fprintf(stderr, "usage: netcheck client --host IP --certdir DIR [--port N] [--sni NAME] [--mtls-cert F --mtls-key F] [--slow-ms N] [--bytes N] [--async] [--pause] [--cancel-after N]\n");
        return 2;
    }
    if (slow_arg != NULL) {
        g_slow_ms = atoi(slow_arg);
    }
    cctx = make_tls(certdir, SECNET_TLS_CLIENT, mtls_cert, mtls_key, "ca.pem",
                    NULL, 0);
    if (cctx == NULL) {
        fprintf(stderr, "failed to create client TLS context\n");
        return 1;
    }
    secnet_config_init(&cfg);
    if (secnet_create(&cfg, &ctx) != SECNET_OK || secnet_start(ctx) != SECNET_OK) {
        fprintf(stderr, "context init failed\n");
        return 1;
    }
    memset(&ep, 0, sizeof(ep));
    snprintf(ep.host, sizeof(ep.host), "%s", sni != NULL ? sni : host);
    ep.port = port;
    {
        /* TCP destination is always --host; --sni only sets the TLS
         * verification name carried in the peer endpoint. */
        secnet_endpoint_t cep = ep;
        snprintf(cep.host, sizeof(cep.host), "%s", host);
        if (secnet_connect(ctx, &cep, 15000, &conn) != SECNET_OK) {
            fprintf(stderr, "connect failed\n");
            return 1;
        }
    }
    if (secnet_peer_create(ctx, &ep, &peer) != SECNET_OK ||
        secnet_peer_set_connection(peer, conn) != SECNET_OK ||
        secnet_peer_set_tls_context(peer, cctx) != SECNET_OK ||
        secnet_session_create(ctx, peer, &session) != SECNET_OK ||
        secnet_session_establish(session, 15000, on_io, &calls, &op) != SECNET_OK ||
        wait_session(ctx, session) != 0) {
        fprintf(stderr, "TLS/session establish failed\n");
        return 1;
    }
    printf("SESSION ESTABLISHED\n");
    fflush(stdout);

    {
        secnet_transfer_t *tx = NULL;
        char buf[XFER_CHUNK];
        size_t total = 0;
        st = secnet_transfer_create(ctx, session, SECNET_XFER_SENDER,
                                    (uint64_t)xfer_bytes, XFER_CHUNK, NULL, NULL, &tx);
        if (st != SECNET_OK) {
            fprintf(stderr, "transfer create failed: %d\n", (int)st);
            return 1;
        }
        while (total < xfer_bytes) {
            size_t chunk = xfer_bytes - total > XFER_CHUNK ? XFER_CHUNK : xfer_bytes - total;
            size_t sent = 0;
            for (size_t i = 0; i < chunk; i++) {
                buf[i] = (char)pattern_byte(total + i);
            }
            st = secnet_transfer_send(tx, buf, chunk, 15000, &sent);
            if (st != SECNET_OK || sent != chunk) {
                fprintf(stderr, "transfer send failed: %d\n", (int)st);
                return 1;
            }
            total += sent;
        }
        printf("TRANSFER SENT (%zu bytes)\n", total);
        fflush(stdout);
        secnet_transfer_destroy(tx);
    }

    {
        secnet_file_config_t fc;
        secnet_file_transfer_t *ft = NULL;
        st = 0;
        snprintf(path, sizeof(path), "/tmp/netcheck_payload_%ld.bin", (long)getpid());
        fp = fopen(path, "wb");
        if (fp == NULL) {
            fprintf(stderr, "cannot create source file\n");
            return 1;
        }
        for (size_t i = 0; i < xfer_bytes; i++) {
            unsigned char b = pattern_byte(i);
            if (fwrite(&b, 1, 1, fp) != 1) {
                fclose(fp);
                return 1;
            }
        }
        fclose(fp);
        secnet_file_config_init(&fc);
        fc.role = SECNET_FILE_SENDER;
        fc.path = path;
        fc.chunk_size = XFER_CHUNK;
        fc.timeout_ms = 15000;
        fc.progress_cb = slow_progress_cb;
        st = secnet_file_create(ctx, session, &fc, &ft);
        if (st != SECNET_OK) {
            fprintf(stderr, "file create failed: %d\n", (int)st);
            remove(path);
            return 1;
        }
        if (cancel_after > 0) {
            size_t seen = 0;
            st = secnet_file_start_async(ft);
            if (st != SECNET_OK) {
                fprintf(stderr, "file start_async failed: %d\n", (int)st);
                remove(path);
                return 1;
            }
            for (int i = 0; i < 200000; i++) {
                secnet_file_async_state_t s = secnet_file_async_state_of(ft);
                secnet_file_info_t fi;
                if (s == SECNET_FILE_ASYNC_FAILED || s == SECNET_FILE_ASYNC_COMPLETED) {
                    break;
                }
                st = secnet_file_poll_async(ft, 2);
                if (st == SECNET_ERR_CANCELLED) {
                    break;
                }
                if (secnet_file_get_info(ft, &fi) == SECNET_OK) {
                    seen = (size_t)fi.transferred;
                    if (seen >= cancel_after && s == SECNET_FILE_ASYNC_ACTIVE) {
                        (void)secnet_file_cancel(ft);
                    }
                }
            }
            printf("FILE CANCELLED (state=%d transferred=%zu)\n",
                   (int)secnet_file_async_state_of(ft), seen);
            fflush(stdout);
            secnet_file_destroy(ft);
            remove(path);
        } else if (async_mode) {
            int paused = 0;
            st = secnet_file_start_async(ft);
            if (st != SECNET_OK) {
                fprintf(stderr, "file start_async failed: %d\n", (int)st);
                remove(path);
                return 1;
            }
            for (int i = 0; i < 2000000; i++) {
                secnet_file_async_state_t s = secnet_file_async_state_of(ft);
                if (s == SECNET_FILE_ASYNC_COMPLETED || s == SECNET_FILE_ASYNC_FAILED ||
                    s == SECNET_FILE_ASYNC_CANCELLED) {
                    break;
                }
                st = secnet_file_poll_async(ft, 2);
                if (st != SECNET_OK && st != SECNET_ERR_AGAIN && st != SECNET_ERR_TIMEOUT) {
                    break;
                }
                if (pause_mode && !paused && secnet_file_async_state_of(ft) == SECNET_FILE_ASYNC_ACTIVE) {
                    if (secnet_file_pause_async(ft) == SECNET_OK) {
                        for (int k = 0; k < 10; k++) {
                            (void)secnet_file_poll_async(ft, 1);
                        }
                        (void)secnet_file_resume_async(ft);
                    }
                    paused = 1;
                }
            }
            if (secnet_file_async_state_of(ft) != SECNET_FILE_ASYNC_COMPLETED) {
                fprintf(stderr, "async file send failed: state=%d st=%d\n",
                        (int)secnet_file_async_state_of(ft), (int)st);
                remove(path);
                return 1;
            }
            {
                secnet_file_info_t fi;
                if (secnet_file_get_info(ft, &fi) == SECNET_OK) {
                    printf("FILE SENT (async, %llu bytes, sha256=%s, paused=%d)\n",
                           (unsigned long long)fi.total_size, fi.sha256, paused);
                }
            }
            fflush(stdout);
            secnet_file_destroy(ft);
            remove(path);
        } else {
            st = secnet_file_run(ft);
            remove(path);
            if (st != SECNET_OK) {
                fprintf(stderr, "file send failed: %d\n", (int)st);
                return 1;
            }
            {
                secnet_file_info_t fi;
                if (secnet_file_get_info(ft, &fi) == SECNET_OK) {
                    printf("FILE SENT (%llu bytes, sha256=%s)\n",
                           (unsigned long long)fi.total_size, fi.sha256);
                }
            }
            fflush(stdout);
            secnet_file_destroy(ft);
        }
    }

    {
        secnet_peer_info_t pinfo;
        if (secnet_peer_get_info(peer, &pinfo) == SECNET_OK) {
            printf("SERVER authenticated=%d fingerprint=%.16s...\n",
                   pinfo.authenticated, pinfo.cert_fingerprint);
            fflush(stdout);
        }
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
    printf("CLIENT DONE\n");
    return 0;
}

static int run_discover(int argc, char **argv) {
    const char *peer_id = arg_value(argc, argv, "--peer-id");
    const char *port_arg = arg_value(argc, argv, "--port");
    const char *service_arg = arg_value(argc, argv, "--service-port");
    const char *seconds_arg = arg_value(argc, argv, "--seconds");
    uint16_t port = port_arg != NULL ? (uint16_t)atoi(port_arg) : SECNET_DISCOVERY_DEFAULT_PORT;
    uint16_t service = service_arg != NULL ? (uint16_t)atoi(service_arg) : 47600;
    int seconds = seconds_arg != NULL ? atoi(seconds_arg) : 5;
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_discovery_config_t dc;
    secnet_discovery_t *d = NULL;

    if (peer_id == NULL) {
        fprintf(stderr, "usage: netcheck discover --peer-id ID [--port N] [--service-port N] [--seconds N]\n");
        return 2;
    }
    secnet_config_init(&cfg);
    if (secnet_create(&cfg, &ctx) != SECNET_OK || secnet_start(ctx) != SECNET_OK) {
        fprintf(stderr, "context init failed\n");
        return 1;
    }
    secnet_discovery_config_init(&dc);
    dc.discovery_port = port;
    dc.service_port = service;
    dc.peer_id = peer_id;
    dc.announce_interval_ms = 1000;
    dc.peer_ttl_ms = 5000;
    if (secnet_discovery_start(ctx, &dc, NULL, NULL, &d) != SECNET_OK) {
        fprintf(stderr, "discovery start failed\n");
        return 1;
    }
    for (int i = 0; i < seconds * 10; i++) {
        secnet_discovered_peer_t peers[8];
        size_t count = 0;
        secnet_discovery_poll(d, 100);
        if (secnet_discovery_get_peers(d, peers, 8, &count) == SECNET_OK) {
            for (size_t k = 0; k < count; k++) {
                printf("PEER %s host=%s service_port=%u\n", peers[k].peer_id,
                       peers[k].endpoint.host, (unsigned)peers[k].endpoint.port);
                fflush(stdout);
            }
        }
    }
    secnet_discovery_stop(d);
    secnet_destroy(ctx);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: netcheck <server|client|discover> [options]\n");
        return 2;
    }
    if (strcmp(argv[1], "server") == 0) {
        return run_server(argc, argv);
    }
    if (strcmp(argv[1], "client") == 0) {
        return run_client(argc, argv);
    }
    if (strcmp(argv[1], "discover") == 0) {
        return run_discover(argc, argv);
    }
    fprintf(stderr, "unknown command %s\n", argv[1]);
    return 2;
}
