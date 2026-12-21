#define _POSIX_C_SOURCE 200809L
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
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

static int g_progress_calls = 0;

static void progress_cb(void *ud, uint64_t transferred, uint64_t total) {
    (void)ud;
    (void)transferred;
    (void)total;
    g_progress_calls++;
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

static void write_pattern_file(const char *path, size_t len) {
    FILE *fp = fopen(path, "wb");
    assert(fp != NULL);
    for (size_t i = 0; i < len; i++) {
        unsigned char b = (unsigned char)((i * 37u + 11u) & 0xffu);
        assert(fwrite(&b, 1, 1, fp) == 1);
    }
    assert(fclose(fp) == 0);
}

static void verify_pattern_file(const char *path, size_t len) {
    FILE *fp = fopen(path, "rb");
    unsigned char *buf = malloc(len == 0 ? 1 : len);
    assert(fp != NULL && buf != NULL);
    assert(fread(buf, 1, len, fp) == len);
    for (size_t i = 0; i < len; i++) {
        unsigned char expected = (unsigned char)((i * 37u + 11u) & 0xffu);
        assert(buf[i] == expected);
    }
    assert(fgetc(fp) == EOF);
    assert(fclose(fp) == 0);
    free(buf);
}

typedef struct scenario {
    const char *src_name;
    size_t size;
    int receiver_uses_file_path;
    int preseed_part;
    secnet_status_t sender_expect;
    secnet_status_t receiver_expect;
    int pin_wrong;
} scenario_t;

static const scenario_t g_scenarios[] = {
    { "payload.bin", 1024, 0, 0, SECNET_OK, SECNET_OK, 0 },
    { "payload.bin", 1024, 0, 0, SECNET_ERR_EXISTS, SECNET_ERR_EXISTS, 0 },
    { "empty.bin", 0, 0, 0, SECNET_OK, SECNET_OK, 0 },
    { "caf\xc3\xa9-\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e.txt", 1000, 0, 0, SECNET_OK, SECNET_OK, 0 },
    { "big.bin", 300000, 0, 0, SECNET_OK, SECNET_OK, 0 },
    { "resume.bin", 1024, 0, 1, SECNET_OK, SECNET_OK, 0 },
    { "payload.bin", 1024, 1, 0, SECNET_ERR_INVALID_ARGUMENT, SECNET_ERR_INVALID_ARGUMENT, 0 },
    { "missing.bin", 1024, 0, 0, SECNET_ERR_IO, SECNET_ERR_IO, 0 },
    { "pin.bin", 512, 0, 0, SECNET_ERR_INTEGRITY, SECNET_ERR_INTEGRITY, 1 },
    { "link.bin", 512, 0, 0, SECNET_ERR_IO, SECNET_ERR_IO, 0 },
};

#define SCENARIO_COUNT (sizeof(g_scenarios) / sizeof(g_scenarios[0]))

static void ensure_source_files(const char *dir, const scenario_t *sc) {
    char path[768];
    if (strcmp(sc->src_name, "missing.bin") == 0 || strcmp(sc->src_name, "pin.bin") == 0 ||
        strcmp(sc->src_name, "link.bin") == 0) {
        return;
    }
    snprintf(path, sizeof(path), "%s/%s", dir, sc->src_name);
    if (access(path, F_OK) == 0) {
        return;
    }
    if (strcmp(sc->src_name, "resume.bin") == 0) {
        write_pattern_file(path, sc->size);
    } else {
        write_pattern_file(path, sc->size);
    }
}

static void run_sender_round(secnet_context_t *ctx, secnet_session_t *session,
                             const char *src_dir, const scenario_t *sc) {
    secnet_file_config_t fc;
    secnet_file_transfer_t *ft = NULL;
    secnet_file_info_t info;
    char path[768];
    secnet_status_t st;

    snprintf(path, sizeof(path), "%s/%s", src_dir, sc->src_name);
    secnet_file_config_init(&fc);
    fc.role = SECNET_FILE_SENDER;
    fc.path = path;
    fc.chunk_size = (sc->size > 100000) ? (64u * 1024u) : 256u;
    fc.timeout_ms = (sc->sender_expect == SECNET_ERR_IO) ? 500u : 4000u;
    fc.progress_cb = progress_cb;
    assert(secnet_file_create(ctx, session, &fc, &ft) == SECNET_OK);
    g_progress_calls = 0;
    st = secnet_file_run(ft);
    assert(st == sc->sender_expect);
    if (st != SECNET_OK) {
        assert(secnet_file_run(ft) == SECNET_ERR_INVALID_STATE);
    }
    assert(secnet_file_get_info(ft, &info) == SECNET_OK);
    if (sc->sender_expect == SECNET_OK) {
        assert(info.completed == 1);
        assert(info.total_size == (uint64_t)sc->size);
        assert(sc->size == 0 || g_progress_calls >= 1);
    }
    assert(secnet_file_destroy(ft) == SECNET_OK);
}

static void sender_proc(const char *cert_dir, uint16_t port, const char *src_dir) {
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_connection_t *conn = NULL;
    secnet_peer_t *peer = NULL;
    secnet_session_t *session = NULL;
    secnet_tls_context_t *cctx = NULL;
    secnet_endpoint_t ep;
    secnet_operation_t *op = NULL;
    size_t i;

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
    for (int k = 0; k < 500 &&
         secnet_session_get_state(session) != (secnet_status_t)SECNET_SESSION_ESTABLISHED; k++) {
        secnet_context_poll(ctx, 10);
        sleep_ms(1);
    }
    assert(secnet_session_get_state(session) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);

    /* Invalid sender filename rejected at creation (no wire traffic). */
    {
        secnet_file_config_t fc;
        secnet_file_transfer_t *bad = NULL;
        secnet_file_config_init(&fc);
        fc.role = SECNET_FILE_SENDER;
        fc.path = "/tmp/..";
        fc.chunk_size = 256;
        assert(secnet_file_create(ctx, session, &fc, &bad) == SECNET_ERR_INVALID_ARGUMENT);
        assert(bad == NULL);
    }

    for (i = 0; i < SCENARIO_COUNT; i++) {
        if (i == 1) {
            /* Second transfer of payload.bin succeeds only after receiver created it. */
        }
        run_sender_round(ctx, session, src_dir, &g_scenarios[i]);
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
    char not_a_dir[512];
    char preseed_path[768];
    char check_path[768];
    size_t i;

    (void)argc;
    assert(mkdtemp(sender_dir) != NULL);
    assert(mkdtemp(recv_dir) != NULL);
    snprintf(not_a_dir, sizeof(not_a_dir), "%s/notadir", recv_dir);
    {
        FILE *f = fopen(not_a_dir, "wb");
        assert(f != NULL);
        fclose(f);
    }
    for (i = 0; i < SCENARIO_COUNT; i++) {
        ensure_source_files(sender_dir, &g_scenarios[i]);
    }
    {
        char pin_path[768];
        snprintf(pin_path, sizeof(pin_path), "%s/pin.bin", sender_dir);
        write_pattern_file(pin_path, 512);
        snprintf(pin_path, sizeof(pin_path), "%s/link.bin", sender_dir);
        write_pattern_file(pin_path, 512);
    }
    /* Symlink attack: .part is a symlink to a victim file; receiver must refuse. */
    {
        char victim[768], linkp[768];
        snprintf(victim, sizeof(victim), "%s/victim.txt", recv_dir);
        {
            FILE *vf = fopen(victim, "wb");
            assert(vf != NULL);
            fputs("do-not-touch", vf);
            fclose(vf);
        }
        snprintf(linkp, sizeof(linkp), "%s/link.bin.part", recv_dir);
        assert(symlink(victim, linkp) == 0);
    }
    /* Pre-seed half of resume.bin.part with the correct first half. */
    snprintf(preseed_path, sizeof(preseed_path), "%s/resume.bin.part", recv_dir);
    {
        FILE *f = fopen(preseed_path, "wb");
        assert(f != NULL);
        for (size_t k = 0; k < 512; k++) {
            unsigned char b = (unsigned char)((k * 37u + 11u) & 0xffu);
            assert(fwrite(&b, 1, 1, f) == 1);
        }
        fclose(f);
    }

    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    listener = open_listener(ctx, &port);
    assert(listener != NULL);

    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        sender_proc(cert_dir, port, sender_dir);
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

    for (int k = 0; k < 500 &&
         secnet_session_get_state(server_session) != (secnet_status_t)SECNET_SESSION_ESTABLISHED; k++) {
        secnet_context_poll(ctx, 10);
        sleep_ms(1);
    }
    assert(secnet_session_get_state(server_session) == (secnet_status_t)SECNET_SESSION_ESTABLISHED);

    for (i = 0; i < SCENARIO_COUNT; i++) {
        const scenario_t *sc = &g_scenarios[i];
        secnet_file_config_t fc;
        secnet_file_transfer_t *ft = NULL;
        secnet_file_info_t info;
        secnet_status_t st;

        secnet_file_config_init(&fc);
        fc.role = SECNET_FILE_RECEIVER;
        fc.path = sc->receiver_uses_file_path ? not_a_dir : recv_dir;
        fc.chunk_size = (sc->size > 100000) ? (64u * 1024u) : 256u;
        fc.timeout_ms = (sc->receiver_expect == SECNET_ERR_TIMEOUT) ? 800u : 4000u;
        fc.progress_cb = progress_cb;
        if (sc->pin_wrong) {
            fc.expected_sha256 = "0000000000000000000000000000000000000000000000000000000000000000";
        }
        assert(secnet_file_create(ctx, server_session, &fc, &ft) == SECNET_OK);
        g_progress_calls = 0;
        st = secnet_file_run(ft);
        assert(st == sc->receiver_expect);
        if (st != SECNET_OK) {
            /* Failed transfers cannot be re-run on the same descriptor. */
            assert(secnet_file_run(ft) == SECNET_ERR_INVALID_STATE);
        }
        assert(secnet_file_get_info(ft, &info) == SECNET_OK);
        if (sc->receiver_expect == SECNET_OK) {
            assert(info.completed == 1);
            assert(strcmp(info.name, sc->src_name) == 0);
            assert(info.total_size == (uint64_t)sc->size);
            assert(info.transferred == (uint64_t)sc->size);
            assert(strlen(info.sha256) == 64);
            if (strcmp(sc->src_name, "resume.bin") == 0) {
                assert(g_progress_calls >= 1);
            }
        }
        assert(secnet_file_destroy(ft) == SECNET_OK);
    }

    snprintf(check_path, sizeof(check_path), "%s/payload.bin", recv_dir);
    verify_pattern_file(check_path, 1024);
    snprintf(check_path, sizeof(check_path), "%s/empty.bin", recv_dir);
    verify_pattern_file(check_path, 0);
    snprintf(check_path, sizeof(check_path), "%s/caf\xc3\xa9-\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e.txt", recv_dir);
    verify_pattern_file(check_path, 1000);
    snprintf(check_path, sizeof(check_path), "%s/big.bin", recv_dir);
    verify_pattern_file(check_path, 300000);
    snprintf(check_path, sizeof(check_path), "%s/resume.bin", recv_dir);
    verify_pattern_file(check_path, 1024);

    {
        char victim[768], linkp[768], buf[32];
        FILE *vf;
        size_t n;
        snprintf(victim, sizeof(victim), "%s/victim.txt", recv_dir);
        vf = fopen(victim, "rb");
        assert(vf != NULL);
        n = fread(buf, 1, sizeof(buf) - 1, vf);
        fclose(vf);
        buf[n] = '\0';
        assert(strcmp(buf, "do-not-touch") == 0);
        snprintf(linkp, sizeof(linkp), "%s/link.bin", recv_dir);
        assert(access(linkp, F_OK) != 0);
        snprintf(linkp, sizeof(linkp), "%s/link.bin.part", recv_dir);
        unlink(linkp);
        remove(victim);
    }
    {
        char pp[768];
        struct stat stbuf;
        snprintf(pp, sizeof(pp), "%s/pin.bin.part", recv_dir);
        assert(stat(pp, &stbuf) != 0);
        snprintf(pp, sizeof(pp), "%s/pin.bin", recv_dir);
        assert(stat(pp, &stbuf) != 0);
    }

    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    secnet_connection_close(server);
    secnet_session_destroy(server_session);
    secnet_peer_destroy(server_peer);
    secnet_tls_context_destroy(sctx);
    secnet_listener_close(listener);
    secnet_destroy(ctx);

    for (i = 0; i < SCENARIO_COUNT; i++) {
        char p[768];
        snprintf(p, sizeof(p), "%s/%s", sender_dir, g_scenarios[i].src_name);
        remove(p);
        snprintf(p, sizeof(p), "%s/%s", recv_dir, g_scenarios[i].src_name);
        remove(p);
    }
    remove(preseed_path);
    remove(not_a_dir);
    {
        char pin_path[768];
        snprintf(pin_path, sizeof(pin_path), "%s/pin.bin", sender_dir);
        remove(pin_path);
        snprintf(pin_path, sizeof(pin_path), "%s/pin.bin", recv_dir);
        remove(pin_path);
    }
    rmdir(sender_dir);
    rmdir(recv_dir);

    printf("File transfer edge cases OK\n");
    return 0;
}
