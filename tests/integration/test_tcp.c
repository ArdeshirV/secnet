#define _POSIX_C_SOURCE 200809L
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#include "secnet/secnet.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define LARGE_LEN (1024u * 1024u)

static void test_frame(void) {
    uint8_t buf[8];
    size_t used = 0;
    size_t consumed = 0;
    secnet_frame_header_t hdr;
    secnet_frame_header_t out;

    hdr.version = 1;
    hdr.flags = 0xa5;
    hdr.payload_len = 12345;
    memset(buf, 0, sizeof(buf));
    assert(secnet_frame_encode(&hdr, buf, sizeof(buf) - 1, &used) == SECNET_ERR_LIMIT);
    assert(secnet_frame_encode(&hdr, buf, sizeof(buf), &used) == SECNET_OK);
    assert(used == 8);
    assert(secnet_frame_encode(NULL, buf, sizeof(buf), &used) == SECNET_ERR_INVALID_ARGUMENT);

    assert(secnet_frame_decode(buf, 7, &out, &consumed) == SECNET_ERR_AGAIN);
    assert(secnet_frame_decode(buf, 8, &out, &consumed) == SECNET_OK);
    assert(out.version == 1 && out.flags == 0xa5 && out.payload_len == 12345);
    assert(consumed == 8);

    buf[0] = 2;
    assert(secnet_frame_decode(buf, 8, &out, &consumed) == SECNET_ERR_UNSUPPORTED);
    buf[0] = 1;
    buf[4] = 0x7f;
    buf[5] = 0xff;
    buf[6] = 0xff;
    buf[7] = 0xff;
    assert(secnet_frame_decode(buf, 8, &out, &consumed) == SECNET_ERR_LIMIT);
    assert(secnet_frame_decode(NULL, 8, &out, &consumed) == SECNET_ERR_INVALID_ARGUMENT);
}

static secnet_listener_t *open_listener(secnet_context_t *ctx, uint16_t *port_out) {
    secnet_endpoint_t ep;
    secnet_listener_t *listener = NULL;
    uint32_t p;

    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    for (p = 49152; p < 65535; p++) {
        ep.port = (uint16_t)p;
        if (secnet_listen(ctx, &ep, 8, &listener) == SECNET_OK) {
            *port_out = (uint16_t)p;
            return listener;
        }
    }
    return NULL;
}

static void fill_pattern(uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        p[i] = (uint8_t)((i * 131u + 17u) & 0xffu);
    }
}

static void test_large_transfer(secnet_context_t *ctx, secnet_listener_t *listener,
                                uint16_t port) {
    secnet_endpoint_t ep;
    secnet_connection_t *conn = NULL;
    secnet_connection_t *peer = NULL;
    uint8_t *sendbuf = malloc(LARGE_LEN);
    uint8_t *recvbuf = malloc(LARGE_LEN);
    pid_t pid;
    int status = 0;
    size_t sent = 0;

    assert(sendbuf != NULL && recvbuf != NULL);
    fill_pattern(sendbuf, LARGE_LEN);
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    ep.port = port;

    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        size_t got = 0;
        secnet_status_t st;
        st = secnet_connect(ctx, &ep, 2000, &conn);
        if (st != SECNET_OK) {
            _exit(10);
        }
        st = secnet_connection_send(conn, sendbuf, LARGE_LEN, 2000, &sent);
        if (st != SECNET_OK || sent != LARGE_LEN) {
            _exit(11);
        }
        st = secnet_connection_recv(conn, recvbuf, 4, 2000, &got);
        if (st != SECNET_OK || got != 4 || memcmp(recvbuf, "ACK!", 4) != 0) {
            _exit(12);
        }
        secnet_connection_close(conn);
        _exit(0);
    }

    assert(secnet_listener_accept(listener, 2000, &peer) == SECNET_OK);
    {
        size_t total = 0;
        while (total < LARGE_LEN) {
            size_t n = 0;
            secnet_status_t st = secnet_connection_recv(peer, recvbuf + total,
                                                         LARGE_LEN - total, 2000, &n);
            assert(st == SECNET_OK);
            assert(n > 0);
            total += n;
        }
        assert(memcmp(sendbuf, recvbuf, LARGE_LEN) == 0);
    }
    assert(secnet_connection_send(peer, "ACK!", 4, 2000, &sent) == SECNET_OK);
    assert(sent == 4);
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    secnet_connection_close(peer);
    free(sendbuf);
    free(recvbuf);
}

static void test_timeouts_and_failures(secnet_context_t *ctx, secnet_listener_t *listener) {
    secnet_endpoint_t ep;
    secnet_connection_t *conn = NULL;

    assert(secnet_listener_accept(listener, 30, &conn) == SECNET_ERR_TIMEOUT);
    assert(conn == NULL);

    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    ep.port = 1;
    assert(secnet_connect(ctx, &ep, 200, &conn) == SECNET_ERR_IO);
    assert(conn == NULL);

    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "invalid.invalid");
    ep.port = 1;
    assert(secnet_connect(ctx, &ep, 200, &conn) == SECNET_ERR_NOT_FOUND);

    memset(&ep, 0, sizeof(ep));
    assert(secnet_listen(ctx, &ep, 1, NULL) == SECNET_ERR_INVALID_ARGUMENT);
    memset(ep.host, 'x', sizeof(ep.host));
    assert(secnet_listen(ctx, &ep, 1, &listener) == SECNET_ERR_INVALID_ARGUMENT);
}

static void test_closed_peer(secnet_context_t *ctx, secnet_listener_t *listener, uint16_t port) {
    secnet_endpoint_t ep;
    secnet_connection_t *peer = NULL;
    pid_t pid;
    int status = 0;
    uint8_t buf[16];
    size_t n = 0;

    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    ep.port = port;
    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        secnet_connection_t *c = NULL;
        if (secnet_connect(ctx, &ep, 2000, &c) != SECNET_OK) {
            _exit(20);
        }
        secnet_connection_close(c);
        _exit(0);
    }
    assert(secnet_listener_accept(listener, 2000, &peer) == SECNET_OK);
    while (secnet_connection_recv(peer, buf, sizeof(buf), 2000, &n) == SECNET_OK) {
        /* drain until EOF */
    }
    assert(secnet_connection_state(peer) == SECNET_CONN_CLOSED);
    assert(secnet_connection_recv(peer, buf, sizeof(buf), 20, &n) == SECNET_ERR_INVALID_STATE);
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    secnet_connection_close(peer);
}

int main(void) {
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_listener_t *listener;
    uint16_t port = 0;
    secnet_endpoint_t ep;
    secnet_connection_t *conn = NULL;

    test_frame();

    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);

    listener = open_listener(ctx, &port);
    assert(listener != NULL);

    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    ep.port = port;
    {
        uint8_t payload[] = {0, 1, 2, 3, 0xff};
        uint8_t got[16];
        size_t sent = 0;
        size_t recvd = 0;
        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            secnet_connection_t *c = NULL;
            if (secnet_connect(ctx, &ep, 2000, &c) != SECNET_OK) {
                _exit(30);
            }
            if (secnet_connection_send(c, payload, sizeof(payload), 2000, &sent) != SECNET_OK) {
                _exit(31);
            }
            if (secnet_connection_recv(c, got, sizeof(got), 2000, &recvd) != SECNET_OK) {
                _exit(32);
            }
            if (recvd != sizeof(payload) || memcmp(got, payload, sizeof(payload)) != 0) {
                _exit(33);
            }
            secnet_connection_close(c);
            _exit(0);
        }
        assert(secnet_listener_accept(listener, 2000, &conn) == SECNET_OK);
        assert(secnet_connection_state(conn) == SECNET_CONN_OPEN);
        assert(secnet_connection_recv(conn, got, sizeof(got), 2000, &recvd) == SECNET_OK);
        assert(recvd == sizeof(payload));
        assert(memcmp(got, payload, sizeof(payload)) == 0);
        assert(secnet_connection_send(conn, got, recvd, 2000, &sent) == SECNET_OK);
        {
            int status = 0;
            assert(waitpid(pid, &status, 0) == pid);
            assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        }
        secnet_connection_close(conn);
    }

    {
        secnet_connection_t *self = NULL;
        secnet_connection_t *accepted = NULL;
        size_t sent = 0;
        size_t recvd = 0;
        uint8_t data[] = "hello";
        uint8_t out[8];
        memset(&ep, 0, sizeof(ep));
        strcpy(ep.host, "127.0.0.1");
        ep.port = port;
        assert(secnet_connect(ctx, &ep, 2000, &self) == SECNET_OK);
        assert(secnet_listener_accept(listener, 2000, &accepted) == SECNET_OK);
        assert(secnet_connection_send(self, data, sizeof(data), 2000, &sent) == SECNET_OK);
        assert(secnet_connection_recv(accepted, out, sizeof(out), 2000, &recvd) == SECNET_OK);
        assert(recvd == sizeof(data) && memcmp(out, data, sizeof(data)) == 0);
        assert(secnet_connection_recv(self, out, sizeof(out), 30, &recvd) == SECNET_ERR_TIMEOUT);
        assert(secnet_connection_state(self) == SECNET_CONN_OPEN);
        secnet_connection_close(self);
        secnet_connection_close(accepted);
    }

    test_timeouts_and_failures(ctx, listener);
    test_large_transfer(ctx, listener, port);
    test_closed_peer(ctx, listener, port);

    secnet_listener_close(listener);
    secnet_destroy(ctx);
    printf("tcp integration tests passed\n");
    return 0;
}
