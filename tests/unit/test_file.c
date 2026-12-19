#define _POSIX_C_SOURCE 200809L
#include "secnet/secnet.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void dummy_cb(void *ud, secnet_status_t st, size_t n) {
    (void)ud; (void)st; (void)n;
}

static void sleep_ms(unsigned ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    nanosleep(&ts, NULL);
}

static secnet_listener_t *open_listener(secnet_context_t *ctx, uint16_t *port_out) {
    secnet_endpoint_t ep;
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    for (uint32_t p = 48000; p < 48100; p++) {
        secnet_listener_t *l = NULL;
        ep.port = (uint16_t)p;
        if (secnet_listen(ctx, &ep, 8, &l) == SECNET_OK) {
            *port_out = (uint16_t)p;
            return l;
        }
    }
    return NULL;
}

static void make_tls_ctx(const char *cert_dir, secnet_tls_mode_t mode,
                         secnet_tls_context_t **out) {
    secnet_tls_config_t tc;
    char ca[512], cert[512], key[512];
    secnet_tls_config_init(&tc);
    tc.mode = mode;
    if (mode == SECNET_TLS_CLIENT) {
        snprintf(ca, sizeof(ca), "%s/ca.pem", cert_dir);
        tc.ca_file = ca;
    } else {
        snprintf(cert, sizeof(cert), "%s/server.pem", cert_dir);
        snprintf(key, sizeof(key), "%s/server.key", cert_dir);
        tc.cert_file = cert;
        tc.key_file = key;
    }
    assert(secnet_tls_context_create(&tc, out) == SECNET_OK);
}

static void write_source(const char *path) {
    FILE *fp = fopen(path, "wb");
    assert(fp != NULL);
    for (size_t i = 0; i < 1024; i++) {
        unsigned char b = (unsigned char)((i * 37u + 11u) & 0xffu);
        assert(fwrite(&b, 1, 1, fp) == 1);
    }
    assert(fclose(fp) == 0);
}

static void run_sender_round(secnet_context_t *ctx, secnet_session_t *session,
                             const char *path, secnet_status_t expect) {
    secnet_file_config_t fc;
    secnet_file_transfer_t *ft = NULL;
    secnet_file_info_t info;
    secnet_status_t st;

    secnet_file_config_init(&fc);
    fc.role = SECNET_FILE_SENDER;
    fc.path = path;
    fc.chunk_size = 256;
    fc.timeout_ms = 2000;
    assert(secnet_file_create(ctx, session, &fc, &ft) == SECNET_OK);
    st = secnet_file_run(ft);
    assert(st == expect);
    assert(secnet_file_get_info(ft, &info) == SECNET_OK);
    if (expect == SECNET_OK) {
        assert(info.completed == 1);
        assert(info.total_size == 1024);
    }
    assert(secnet_file_destroy(ft) == SECNET_OK);
}

static void sender_proc(const char *cert_dir, uint16_t port, const char *src_path) {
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
    make_tls_ctx(cert_dir, SECNET_TLS_CLIENT, &cctx);
    assert(secnet_peer_create(ctx, &ep, &peer) == SECNET_OK);
    assert(secnet_peer_set_connection(peer, conn) == SECNET_OK);
    assert(secnet_peer_set_tls_context(peer, cctx) == SECNET_OK);
    assert(secnet_session_create(ctx, peer, &session) == SECNET_OK);
    assert(secnet_session_establish(session, 2000, dummy_cb, NULL, &op) == SECNET_OK);
    for (int i = 0; i < 500 &&
         secnet_session_get_state(session) != (secnet_status_t)SECNET_SESSION_ESTABLISHED; i++) {
        secnet_context_poll(ctx, 10);
        sleep_ms(1);
    }
    assert(secnet_session_get_state(session) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);

    run_sender_round(ctx, session, src_path, SECNET_OK);
    run_sender_round(ctx, session, src_path, SECNET_ERR_EXISTS);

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
    secnet_listener_t *listener;
    secnet_connection_t *server = NULL;
    secnet_peer_t *server_peer = NULL;
    secnet_session_t *server_session = NULL;
    secnet_tls_context_t *sctx = NULL;
    secnet_endpoint_t ep;
    secnet_operation_t *sop = NULL;
    uint16_t port = 0;
    pid_t pid;
    int status = 0;
    char sender_dir[] = "/tmp/secnet_file_sender_XXXXXX";
    char recv_dir[] = "/tmp/secnet_file_recv_XXXXXX";
    char src_path[512];
    char dst_path[512];
    FILE *fp;
    int round;

    (void)argc;
    assert(mkdtemp(sender_dir) != NULL);
    assert(mkdtemp(recv_dir) != NULL);
    snprintf(src_path, sizeof(src_path), "%s/payload.bin", sender_dir);
    snprintf(dst_path, sizeof(dst_path), "%s/payload.bin", recv_dir);
    write_source(src_path);

    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    listener = open_listener(ctx, &port);
    assert(listener != NULL);

    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        sender_proc(cert_dir, port, src_path);
        _exit(0);
    }

    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    ep.port = port;
    assert(secnet_listener_accept(listener, 2000, &server) == SECNET_OK);

    make_tls_ctx(cert_dir, SECNET_TLS_SERVER, &sctx);
    assert(secnet_peer_create(ctx, &ep, &server_peer) == SECNET_OK);
    assert(secnet_peer_set_connection(server_peer, server) == SECNET_OK);
    assert(secnet_peer_set_tls_context(server_peer, sctx) == SECNET_OK);
    assert(secnet_session_create(ctx, server_peer, &server_session) == SECNET_OK);
    assert(secnet_session_establish(server_session, 2000, dummy_cb, NULL, &sop) == SECNET_OK);

    for (int i = 0; i < 500 &&
         secnet_session_get_state(server_session) != (secnet_status_t)SECNET_SESSION_ESTABLISHED; i++) {
        secnet_context_poll(ctx, 10);
        sleep_ms(1);
    }
    assert(secnet_session_get_state(server_session) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);

    for (round = 0; round < 2; round++) {
        secnet_file_config_t fc;
        secnet_file_transfer_t *ft = NULL;
        secnet_file_info_t info;
        secnet_status_t st;

        secnet_file_config_init(&fc);
        fc.role = SECNET_FILE_RECEIVER;
        fc.path = recv_dir;
        fc.chunk_size = 256;
        fc.timeout_ms = 2000;
        assert(secnet_file_create(ctx, server_session, &fc, &ft) == SECNET_OK);
        st = secnet_file_run(ft);
        if (round == 0) {
            assert(st == SECNET_OK);
            assert(secnet_file_get_info(ft, &info) == SECNET_OK);
            assert(info.completed == 1);
            assert(strcmp(info.name, "payload.bin") == 0);
            assert(info.total_size == 1024);
            assert(info.transferred == 1024);
        } else {
            assert(st == SECNET_ERR_EXISTS);
        }
        assert(secnet_file_destroy(ft) == SECNET_OK);
    }

    {
        unsigned char expected = 0;
        unsigned char buf[1024];
        size_t i;
        fp = fopen(dst_path, "rb");
        assert(fp != NULL);
        assert(fread(buf, 1, sizeof(buf), fp) == sizeof(buf));
        assert(fclose(fp) == 0);
        for (i = 0; i < sizeof(buf); i++) {
            expected = (unsigned char)((i * 37u + 11u) & 0xffu);
            assert(buf[i] == expected);
        }
    }

    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    secnet_connection_close(server);
    secnet_session_destroy(server_session);
    secnet_peer_destroy(server_peer);
    secnet_tls_context_destroy(sctx);
    secnet_listener_close(listener);
    secnet_destroy(ctx);
    remove(src_path);
    remove(dst_path);
    rmdir(sender_dir);
    rmdir(recv_dir);

    printf("File transfer OK\n");
    return 0;
}
