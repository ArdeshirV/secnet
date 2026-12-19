#define _POSIX_C_SOURCE 200809L
#include <secnet/secnet.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void on_io(void *ud, secnet_status_t status, size_t n) {
    int *calls = (int *)ud;
    (void)status;
    (void)n;
    (*calls)++;
}

static void sleep_ms(unsigned ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    nanosleep(&ts, NULL);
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
    if (secnet_tls_context_create(&tc, &out) != SECNET_OK) {
        return NULL;
    }
    return out;
}

static int wait_established(secnet_context_t *ctx, secnet_session_t *s) {
    for (int i = 0; i < 500; i++) {
        if (secnet_session_get_state(s) == (secnet_status_t)SECNET_SESSION_ESTABLISHED) {
            return 1;
        }
        secnet_context_poll(ctx, 10);
        sleep_ms(1);
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *cert_dir = argc > 1 ? argv[1] : "tests/certs";
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_endpoint_t ep;
    secnet_listener_t *listener = NULL;
    secnet_connection_t *server = NULL, *client = NULL;
    secnet_peer_t *cpeer = NULL;
    secnet_session_t *csession = NULL;
    secnet_tls_context_t *sctx = NULL;
    secnet_operation_t *op = NULL;
    uint16_t port = 49500;
    pid_t pid;
    int status = 0;
    int calls = 0;
    char payload[1024];

    for (size_t i = 0; i < sizeof(payload); i++) {
        payload[i] = (char)(i % 256);
    }
    secnet_config_init(&cfg);
    if (secnet_create(&cfg, &ctx) != SECNET_OK || secnet_start(ctx) != SECNET_OK) {
        fprintf(stderr, "context init failed\n");
        return 1;
    }
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    for (; port < 49600; port++) {
        ep.port = port;
        if (secnet_listen(ctx, &ep, 8, &listener) == SECNET_OK) {
            break;
        }
    }
    if (listener == NULL) {
        fprintf(stderr, "listen failed\n");
        return 1;
    }

    pid = fork();
    if (pid < 0) {
        fprintf(stderr, "fork failed\n");
        return 1;
    }
    if (pid == 0) {
        secnet_context_t *cctx_ctx = NULL;
        secnet_connection_t *cconn = NULL;
        secnet_peer_t *cpeer2 = NULL;
        secnet_session_t *csess = NULL;
        secnet_tls_context_t *tls = NULL;
        secnet_transfer_t *tx = NULL;
        secnet_config_init(&cfg);
        if (secnet_create(&cfg, &cctx_ctx) != SECNET_OK ||
            secnet_start(cctx_ctx) != SECNET_OK ||
            secnet_connect(cctx_ctx, &ep, 2000, &cconn) != SECNET_OK) {
            _exit(2);
        }
        tls = make_tls(cert_dir, 0);
        if (tls == NULL ||
            secnet_peer_create(cctx_ctx, &ep, &cpeer2) != SECNET_OK ||
            secnet_peer_set_connection(cpeer2, cconn) != SECNET_OK ||
            secnet_peer_set_tls_context(cpeer2, tls) != SECNET_OK ||
            secnet_session_create(cctx_ctx, cpeer2, &csess) != SECNET_OK ||
            secnet_session_establish(csess, 2000, on_io, &calls, &op) != SECNET_OK ||
            !wait_established(cctx_ctx, csess)) {
            _exit(3);
        }
        if (secnet_transfer_create(cctx_ctx, csess, SECNET_XFER_SENDER,
                                   sizeof(payload), 256, NULL, NULL, &tx) != SECNET_OK) {
            _exit(4);
        }
        for (size_t off = 0; off < sizeof(payload);) {
            size_t chunk = sizeof(payload) - off > 256 ? 256 : sizeof(payload) - off;
            size_t sent = 0;
            if (secnet_transfer_send(tx, payload + off, chunk, 2000, &sent) != SECNET_OK) {
                _exit(5);
            }
            off += sent;
        }
        secnet_transfer_destroy(tx);
        secnet_session_destroy(csess);
        secnet_connection_close(cconn);
        secnet_peer_destroy(cpeer2);
        secnet_tls_context_destroy(tls);
        secnet_destroy(cctx_ctx);
        _exit(0);
    }

    if (secnet_listener_accept(listener, 2000, &server) != SECNET_OK) {
        fprintf(stderr, "accept failed\n");
        return 1;
    }
    sctx = make_tls(cert_dir, 1);
    if (sctx == NULL ||
        secnet_peer_create(ctx, &ep, &cpeer) != SECNET_OK ||
        secnet_peer_set_connection(cpeer, server) != SECNET_OK ||
        secnet_peer_set_tls_context(cpeer, sctx) != SECNET_OK ||
        secnet_session_create(ctx, cpeer, &csession) != SECNET_OK ||
        secnet_session_establish(csession, 2000, on_io, &calls, &op) != SECNET_OK ||
        !wait_established(ctx, csession)) {
        fprintf(stderr, "server session establish failed\n");
        return 1;
    }

    {
        secnet_transfer_t *rx = NULL;
        char buf[256];
        size_t total = 0;
        if (secnet_transfer_create(ctx, csession, SECNET_XFER_RECEIVER,
                                   sizeof(payload), 256, NULL, NULL, &rx) != SECNET_OK) {
            fprintf(stderr, "receiver create failed\n");
            return 1;
        }
        while (total < sizeof(payload)) {
            size_t got = 0;
            if (secnet_transfer_recv(rx, buf, sizeof(buf), 2000, &got) != SECNET_OK ||
                got == 0 || memcmp(buf, payload + total, got) != 0) {
                fprintf(stderr, "receive mismatch\n");
                return 1;
            }
            total += got;
        }
        {
            secnet_transfer_info_t info;
            if (secnet_transfer_get_info(rx, &info) != SECNET_OK ||
                info.state != SECNET_XFER_COMPLETED ||
                info.transferred != sizeof(payload)) {
                fprintf(stderr, "transfer incomplete\n");
                return 1;
            }
        }
        secnet_transfer_destroy(rx);
    }

    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "sender process failed (%d)\n", WEXITSTATUS(status));
        return 1;
    }
    secnet_connection_close(server);
    secnet_session_destroy(csession);
    secnet_peer_destroy(cpeer);
    secnet_tls_context_destroy(sctx);
    secnet_listener_close(listener);
    secnet_destroy(ctx);
    (void)client;
    printf("external consumer TLS transfer OK\n");
    return 0;
}
