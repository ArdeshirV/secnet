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

static void child_send_mode(uint16_t port, int mode) {
    secnet_config_t ccfg;
    secnet_context_t *cctx = NULL;
    secnet_connection_t *c = NULL;
    secnet_endpoint_t cep;
    uint8_t buf[8];
    size_t sent = 0;

    secnet_config_init(&ccfg);
    if (secnet_create(&ccfg, &cctx) != SECNET_OK ||
        secnet_start(cctx) != SECNET_OK) {
        _exit(2);
    }
    memset(&cep, 0, sizeof(cep));
    strcpy(cep.host, "127.0.0.1");
    cep.port = port;
    if (secnet_connect(cctx, &cep, 2000, &c) != SECNET_OK) {
        _exit(3);
    }
    memset(buf, 0, sizeof(buf));
    sleep_ms(200); /* let parent observe idle timeout before any bytes arrive */
    if (mode == 0) {
        buf[0] = 9; /* bad frame version */
        if (secnet_connection_send(c, buf, 8, 2000, &sent) != SECNET_OK) {
            _exit(4);
        }
    } else if (mode == 1) {
        buf[0] = 1;
        buf[4] = 0x7f;
        buf[5] = 0xff;
        buf[6] = 0xff;
        buf[7] = 0xff; /* declared payload > 64 MiB hard cap */
        if (secnet_connection_send(c, buf, 8, 2000, &sent) != SECNET_OK) {
            _exit(5);
        }
    } else {
        buf[0] = 1; /* partial header (4 bytes) then silence */
        if (secnet_connection_send(c, buf, 4, 2000, &sent) != SECNET_OK) {
            _exit(6);
        }
        sleep_ms(300);
    }
    sleep_ms(100);
    secnet_connection_close(c);
    secnet_destroy(cctx);
    _exit(0);
}

int main(void) {
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_listener_t *listener = NULL;
    secnet_endpoint_t ep;
    uint16_t port = 0;
    int mode;

    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    for (port = 49300; port < 49400; port++) {
        ep.port = (uint16_t)port;
        if (secnet_listen(ctx, &ep, 8, &listener) == SECNET_OK) {
            break;
        }
    }
    assert(listener != NULL);

    for (mode = 0; mode < 3; mode++) {
        secnet_connection_t *server = NULL;
        uint8_t buf[64];
        secnet_frame_header_t hdr;
        uint32_t plen = 0;
        pid_t pid;
        int status = 0;
        secnet_status_t expect;

        pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            child_send_mode(port, mode);
        }
        assert(secnet_listener_accept(listener, 3000, &server) == SECNET_OK);

        /* Idle timeout before any byte: connection stays OPEN and usable. */
        assert(secnet_connection_recv_frame(server, buf, sizeof(buf), 50,
                                            &hdr, &plen) == SECNET_ERR_TIMEOUT);
        assert(secnet_connection_state(server) == SECNET_CONN_OPEN);

        expect = (mode == 0) ? SECNET_ERR_UNSUPPORTED
               : (mode == 1) ? SECNET_ERR_LIMIT
                             : SECNET_ERR_TIMEOUT;
        assert(secnet_connection_recv_frame(server, buf, sizeof(buf),
                                            (mode == 2) ? 350u : 2000u,
                                            &hdr, &plen) == expect);
        assert(secnet_connection_state(server) == SECNET_CONN_FAILED);

        assert(waitpid(pid, &status, 0) == pid);
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        secnet_connection_close(server);
    }

    /* Bounded pseudo-random frame sweep: valid-version headers with arbitrary
     * flags/lengths must never crash; errors fail the connection cleanly. */
    {
        uint32_t state = 0xDEADBEEFu;
        for (int iter = 0; iter < 40; iter++) {
            secnet_config_t ccfg;
            secnet_context_t *cctx = NULL;
            secnet_connection_t *cc = NULL, *sc = NULL;
            secnet_endpoint_t cep;
            uint8_t frame[80];
            size_t flen;
            pid_t cpid;
            int cstatus = 0;

            state ^= state << 13; state ^= state >> 17; state ^= state << 5;
            flen = (size_t)(state % 80u);
            for (size_t j = 0; j < flen; j++) {
                state ^= state << 13; state ^= state >> 17; state ^= state << 5;
                frame[j] = (uint8_t)(state & 0xffu);
            }
            if (flen >= 8) {
                frame[0] = 1; /* valid frame version */
                /* payload length must not exceed actual bytes sent */
                uint32_t plen = (uint32_t)(flen - 8);
                frame[4] = (uint8_t)(plen >> 24);
                frame[5] = (uint8_t)(plen >> 16);
                frame[6] = (uint8_t)(plen >> 8);
                frame[7] = (uint8_t)plen;
            }
            cpid = fork();
            assert(cpid >= 0);
            if (cpid == 0) {
                secnet_config_init(&ccfg);
                if (secnet_create(&ccfg, &cctx) != SECNET_OK ||
                    secnet_start(cctx) != SECNET_OK) _exit(2);
                memset(&cep, 0, sizeof(cep));
                strcpy(cep.host, "127.0.0.1");
                cep.port = port;
                if (secnet_connect(cctx, &cep, 2000, &cc) != SECNET_OK) _exit(3);
                {
                    size_t sent = 0;
                    if (flen > 0 &&
                        secnet_connection_send(cc, frame, flen, 2000, &sent) != SECNET_OK) _exit(4);
                }
                sleep_ms(20);
                secnet_connection_close(cc);
                secnet_destroy(cctx);
                _exit(0);
            }
            assert(secnet_listener_accept(listener, 3000, &sc) == SECNET_OK);
            {
                uint8_t out[128];
                secnet_frame_header_t hdr;
                uint32_t plen = 0;
                secnet_status_t st = secnet_connection_recv_frame(sc, out, sizeof(out),
                                                                 500, &hdr, &plen);
                assert(st == SECNET_OK || st == SECNET_ERR_TIMEOUT ||
                       st == SECNET_ERR_UNSUPPORTED || st == SECNET_ERR_LIMIT ||
                       st == SECNET_ERR_INVALID_STATE || st == SECNET_ERR_IO);
            }
            assert(waitpid(cpid, &cstatus, 0) == cpid);
            secnet_connection_close(sc);
        }
    }

    secnet_listener_close(listener);
    secnet_destroy(ctx);
    printf("Frame error handling OK\n");
    return 0;
}
