#define _POSIX_C_SOURCE 200809L
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#include "secnet/secnet.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void sleep_ms(unsigned ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    nanosleep(&ts, NULL);
}

static void on_io(void *ud, secnet_status_t st, size_t n) {
    (void)ud; (void)st; (void)n;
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
    assert(secnet_tls_context_create(&tc, &out) == SECNET_OK);
    return out;
}

typedef struct cb_state {
    int calls;
    secnet_transfer_t *tx;
    int destroy_rc;
    int cancel_rc;
} cb_state_t;

static void cancel_cb(void *ud, const secnet_transfer_info_t *info) {
    cb_state_t *s = (cb_state_t *)ud;
    (void)info;
    s->calls++;
    if (s->calls == 1) {
        s->destroy_rc = (int)secnet_transfer_destroy(s->tx); /* must be rejected */
        s->cancel_rc = (int)secnet_transfer_cancel(s->tx);
    }
}

typedef struct file_cb_state {
    int calls;
    secnet_file_transfer_t *ft;
    int destroy_rc;
    int cancel_rc;
} file_cb_state_t;

static void file_cancel_cb(void *ud, uint64_t transferred, uint64_t total) {
    file_cb_state_t *s = (file_cb_state_t *)ud;
    (void)transferred; (void)total;
    s->calls++;
    if (s->calls == 1) {
        s->destroy_rc = (int)secnet_file_destroy(s->ft);
        s->cancel_rc = (int)secnet_file_cancel(s->ft);
    }
}

static void sender_proc(const char *cert_dir, uint16_t port) {
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_connection_t *conn = NULL;
    secnet_peer_t *peer = NULL;
    secnet_session_t *session = NULL;
    secnet_tls_context_t *cctx;
    secnet_endpoint_t ep;
    secnet_operation_t *op = NULL;
    secnet_transfer_t *tx = NULL;
    cb_state_t st_cb;
    unsigned char payload[64];
    size_t sent = 0;
    secnet_transfer_info_t info;

    memset(payload, 'a', sizeof(payload));
    memset(&st_cb, 0, sizeof(st_cb));

    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    ep.port = port;
    assert(secnet_connect(ctx, &ep, 3000, &conn) == SECNET_OK);
    cctx = make_tls(cert_dir, 0);
    assert(secnet_peer_create(ctx, &ep, &peer) == SECNET_OK);
    assert(secnet_peer_set_connection(peer, conn) == SECNET_OK);
    assert(secnet_peer_set_tls_context(peer, cctx) == SECNET_OK);
    assert(secnet_session_create(ctx, peer, &session) == SECNET_OK);
    assert(secnet_session_establish(session, 3000, on_io, NULL, &op) == SECNET_OK);
    for (int i = 0; i < 1000 &&
         secnet_session_get_state(session) != (secnet_status_t)SECNET_SESSION_ESTABLISHED; i++) {
        secnet_context_poll(ctx, 10);
        sleep_ms(1);
    }
    assert(secnet_session_get_state(session) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);

    assert(secnet_transfer_create(ctx, session, SECNET_XFER_SENDER, 128, 64,
                                  cancel_cb, &st_cb, &tx) == SECNET_OK);
    st_cb.tx = tx;
    assert(secnet_transfer_send(tx, payload, sizeof(payload), 1000, &sent) ==
           SECNET_ERR_CANCELLED);
    assert(sent == 0);
    assert(st_cb.calls == 1);
    assert(st_cb.cancel_rc == SECNET_OK);
    assert(st_cb.destroy_rc == SECNET_ERR_INVALID_STATE);
    assert(secnet_transfer_get_info(tx, &info) == SECNET_OK);
    assert(info.state == SECNET_XFER_CANCELLED);
    /* Cancel is now terminal; callback must not be invoked again. */
    assert(secnet_transfer_cancel(tx) == SECNET_ERR_INVALID_STATE);
    assert(st_cb.calls == 1);
    assert(secnet_transfer_destroy(tx) == SECNET_OK);

    /* File-transfer progress callback: destroy rejected, cancel honoured. */
    {
        secnet_file_config_t fc;
        secnet_file_transfer_t *ft = NULL;
        secnet_file_info_t finfo;
        file_cb_state_t fcb;
        const char *path = "/tmp/secnet_reentrancy_file.bin";
        FILE *fp = fopen(path, "wb");
        unsigned char block[4096];
        secnet_status_t fst;

        memset(&fcb, 0, sizeof(fcb));
        memset(block, 'b', sizeof(block));
        assert(fp != NULL);
        for (int i = 0; i < 64; i++) {
            assert(fwrite(block, 1, sizeof(block), fp) == sizeof(block));
        }
        fclose(fp);

        secnet_file_config_init(&fc);
        fc.role = SECNET_FILE_SENDER;
        fc.path = path;
        fc.chunk_size = 1024;
        fc.timeout_ms = 5000;
        fc.progress_cb = file_cancel_cb;
        fc.user_data = &fcb;
        assert(secnet_file_create(ctx, session, &fc, &ft) == SECNET_OK);
        fcb.ft = ft;
        fst = secnet_file_run(ft);
        if (fst != SECNET_ERR_CANCELLED) {
            fprintf(stderr, "DIAG reentrancy fst=%d calls=%d cancel_rc=%d\n",
                    (int)fst, fcb.calls, fcb.cancel_rc);
        }
        assert(fst == SECNET_ERR_CANCELLED);
        assert(fcb.calls >= 1);
        assert(fcb.cancel_rc == SECNET_OK);
        assert(fcb.destroy_rc == SECNET_ERR_INVALID_STATE);
        assert(secnet_file_get_info(ft, &finfo) == SECNET_OK);
        assert(finfo.cancelled == 1);
        assert(secnet_file_destroy(ft) == SECNET_OK);
        remove(path);
    }

    secnet_connection_close(conn);
    secnet_session_destroy(session);
    secnet_peer_destroy(peer);
    secnet_tls_context_destroy(cctx);
    secnet_destroy(ctx);
}

int main(int argc, char **argv) {
    const char *cert_dir = argc > 1 ? argv[1] : "tests/certs";
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_listener_t *listener = NULL;
    secnet_endpoint_t ep;
    secnet_connection_t *server = NULL;
    uint16_t port = 0;
    pid_t pid;
    int status = 0;

    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    for (port = 49360; port < 49460; port++) {
        ep.port = (uint16_t)port;
        if (secnet_listen(ctx, &ep, 8, &listener) == SECNET_OK) {
            break;
        }
    }
    assert(listener != NULL);

    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        sender_proc(cert_dir, port);
        _exit(0);
    }
    assert(secnet_listener_accept(listener, 3000, &server) == SECNET_OK);
    {
        secnet_peer_t *speer = NULL;
        secnet_session_t *ssess = NULL;
        secnet_tls_context_t *sctx = make_tls(cert_dir, 1);
        secnet_operation_t *sop = NULL;
        int scalls = 0;

        assert(secnet_peer_create(ctx, &ep, &speer) == SECNET_OK);
        assert(secnet_peer_set_connection(speer, server) == SECNET_OK);
        assert(secnet_peer_set_tls_context(speer, sctx) == SECNET_OK);
        assert(secnet_session_create(ctx, speer, &ssess) == SECNET_OK);
        assert(secnet_session_establish(ssess, 3000, on_io, &scalls, &sop) == SECNET_OK);
        for (int i = 0; i < 1000 && scalls == 0; i++) {
            secnet_context_poll(ctx, 10);
            sleep_ms(1);
        }
        assert(secnet_session_get_state(ssess) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);
        /* Read the sender's META frame, then acknowledge with RESUME offset 0 so
         * the sender reaches its progress callback (which cancels the transfer). */
        {
            uint8_t meta[300];
            uint8_t resume[8] = {0};
            secnet_frame_header_t hdr;
            uint32_t plen = 0;
            size_t flen = 0;
            assert(secnet_connection_recv_frame(server, meta, sizeof(meta), 3000,
                                                &hdr, &plen) == SECNET_OK);
            assert(hdr.flags == 0x03);
            assert(secnet_connection_send_frame(server, 0x04, resume, sizeof(resume),
                                                3000, &flen) == SECNET_OK);
        }
        for (int i = 0; i < 2000; i++) {
            sleep_ms(2);
            if (waitpid(pid, &status, WNOHANG) == pid) {
                break;
            }
        }
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        secnet_session_destroy(ssess);
        secnet_peer_destroy(speer);
        secnet_tls_context_destroy(sctx);
    }

    secnet_connection_close(server);
    secnet_listener_close(listener);
    secnet_destroy(ctx);
    printf("Callback reentrancy OK\n");
    return 0;
}
