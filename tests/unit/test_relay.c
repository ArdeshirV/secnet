#define _POSIX_C_SOURCE 200809L
#include "secnet/secnet.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static void sleep_ms(unsigned ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    nanosleep(&ts, NULL);
}

static secnet_listener_t *unused_listener_placeholder(void) { return NULL; }

static void pump(secnet_relay_t *relay, int iterations) {
    for (int i = 0; i < iterations; i++) {
        secnet_relay_poll(relay, 5);
        sleep_ms(1);
    }
}

int main(void) {
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_relay_config_t rc;
    secnet_relay_t *relay = NULL;
    secnet_endpoint_t ep;
    secnet_connection_t *c1 = NULL;
    secnet_connection_t *c2 = NULL;
    uint16_t port = 48600;
    size_t n = 0;

    (void)unused_listener_placeholder;
    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);

    secnet_relay_config_init(&rc);
    rc.bind_host = "127.0.0.1";
    rc.max_pairs = 2;
    relay = NULL;
    for (uint32_t p = 48600; p < 48700 && relay == NULL; p++) {
        rc.port = (uint16_t)p;
        if (secnet_relay_start(ctx, &rc, &relay) == SECNET_OK) {
            port = (uint16_t)p;
        }
    }
    assert(relay != NULL);

    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    ep.port = port;

    assert(secnet_connection_connect_relay(ctx, &ep, "room1", 2000, &c1) == SECNET_OK);
    assert(secnet_connection_connect_relay(ctx, &ep, "room1", 2000, &c2) == SECNET_OK);

    /* Relay parses handshakes and pairs the two halves */
    pump(relay, 20);

    assert(secnet_connection_send(c1, "hello-relay", 11, 2000, &n) == SECNET_OK);
    assert(n == 11);

    {
        char buf[32];
        size_t got = 0;
        int ok = 0;
        for (int i = 0; i < 200; i++) {
            secnet_relay_poll(relay, 5);
            if (secnet_connection_recv(c2, buf, sizeof(buf), 5, &got) == SECNET_OK) {
                assert(got == 11);
                assert(memcmp(buf, "hello-relay", 11) == 0);
                ok = 1;
                break;
            }
            sleep_ms(1);
        }
        assert(ok);
    }

    /* Reverse direction */
    assert(secnet_connection_send(c2, "back", 4, 2000, &n) == SECNET_OK);
    {
        char buf[16];
        size_t got = 0;
        int ok = 0;
        for (int i = 0; i < 200; i++) {
            secnet_relay_poll(relay, 5);
            if (secnet_connection_recv(c1, buf, sizeof(buf), 5, &got) == SECNET_OK) {
                assert(got == 4);
                assert(memcmp(buf, "back", 4) == 0);
                ok = 1;
                break;
            }
            sleep_ms(1);
        }
        assert(ok);
    }

    secnet_connection_close(c1);
    secnet_connection_close(c2);
    secnet_relay_stop(relay);

    /* Authenticated relay: correct secret pairs, wrong secret does not. */
    {
        secnet_relay_t *arelay = NULL;
        secnet_connection_t *a1 = NULL, *a2 = NULL, *bad = NULL;
        uint16_t aport = 0;
        secnet_relay_config_init(&rc);
        rc.bind_host = "127.0.0.1";
        rc.max_pairs = 2;
        rc.auth_secret = "s3cr3t-room-key";
        for (uint32_t p = 48700; p < 48800 && arelay == NULL; p++) {
            rc.port = (uint16_t)p;
            if (secnet_relay_start(ctx, &rc, &arelay) == SECNET_OK) {
                aport = (uint16_t)p;
            }
        }
        assert(arelay != NULL);
        ep.port = aport;
        assert(secnet_connection_connect_relay_auth(ctx, &ep, "aroom", "s3cr3t-room-key",
                                                    2000, &a1) == SECNET_OK);
        assert(secnet_connection_connect_relay_auth(ctx, &ep, "aroom", "s3cr3t-room-key",
                                                    2000, &a2) == SECNET_OK);
        assert(secnet_connection_connect_relay_auth(ctx, &ep, "aroom", "wrong-secret",
                                                    2000, &bad) == SECNET_OK);
        for (int i = 0; i < 20; i++) {
            secnet_relay_poll(arelay, 5);
        }
        /* Wrong-secret half must not pair with the valid room. */
        assert(secnet_connection_send(bad, "intruder", 8, 2000, &n) == SECNET_OK);
        {
            char buf[32];
            size_t got = 0;
            for (int i = 0; i < 30; i++) {
                secnet_relay_poll(arelay, 5);
                assert(secnet_connection_recv(a1, buf, sizeof(buf), 5, &got) != SECNET_OK);
            }
        }
        assert(secnet_connection_send(a1, "authed", 6, 2000, &n) == SECNET_OK);
        {
            char buf[32];
            size_t got = 0;
            int ok = 0;
            for (int i = 0; i < 200; i++) {
                secnet_relay_poll(arelay, 5);
                if (secnet_connection_recv(a2, buf, sizeof(buf), 5, &got) == SECNET_OK) {
                    assert(got == 6 && memcmp(buf, "authed", 6) == 0);
                    ok = 1;
                    break;
                }
                sleep_ms(1);
            }
            assert(ok);
        }
        secnet_connection_close(a1);
        secnet_connection_close(a2);
        secnet_connection_close(bad);
        secnet_relay_stop(arelay);
    }

    /* Multiple pairs in one room: paired halves form isolated pairs. */
    {
        secnet_relay_t *mrelay = NULL;
        secnet_relay_config_t mrc;
        secnet_connection_t *c[4] = {NULL, NULL, NULL, NULL};
        uint16_t mport = 0;
        size_t i;
        int recv_idx = -1;
        char buf[32];
        size_t got = 0;

        secnet_relay_config_init(&mrc);
        mrc.bind_host = "127.0.0.1";
        mrc.max_pairs = 4;
        for (uint32_t p = 48800; p < 48900 && mrelay == NULL; p++) {
            mrc.port = (uint16_t)p;
            if (secnet_relay_start(ctx, &mrc, &mrelay) == SECNET_OK) {
                mport = (uint16_t)p;
            }
        }
        assert(mrelay != NULL);
        ep.port = mport;
        for (i = 0; i < 4; i++) {
            assert(secnet_connection_connect_relay(ctx, &ep, "mroom", 2000, &c[i]) == SECNET_OK);
        }
        for (int k = 0; k < 40; k++) {
            secnet_relay_poll(mrelay, 5);
        }
        assert(secnet_connection_send(c[0], "one", 3, 2000, &n) == SECNET_OK);
        for (int k = 0; k < 300 && recv_idx < 0; k++) {
            secnet_relay_poll(mrelay, 5);
            for (i = 1; i < 4; i++) {
                if (secnet_connection_recv(c[i], buf, sizeof(buf), 2, &got) == SECNET_OK) {
                    assert(got == 3 && memcmp(buf, "one", 3) == 0);
                    assert(recv_idx < 0); /* exactly one partner */
                    recv_idx = (int)i;
                }
            }
            sleep_ms(1);
        }
        assert(recv_idx > 0);
        assert(secnet_connection_send(c[recv_idx], "back", 4, 2000, &n) == SECNET_OK);
        got = 0;
        {
            int ok = 0;
            for (int k = 0; k < 300 && !ok; k++) {
                secnet_relay_poll(mrelay, 5);
                if (secnet_connection_recv(c[0], buf, sizeof(buf), 2, &got) == SECNET_OK) {
                    assert(got == 4 && memcmp(buf, "back", 4) == 0);
                    ok = 1;
                }
                sleep_ms(1);
            }
            assert(ok);
        }
        /* Remaining two clients must pair with each other, not with pair 1. */
        {
            size_t other = 0, left[2];
            int left_idx = 0;
            for (i = 1; i < 4; i++) {
                if ((int)i != recv_idx) {
                    left[left_idx++] = i;
                }
            }
            assert(left_idx == 2);
            assert(secnet_connection_send(c[left[0]], "left", 4, 2000, &n) == SECNET_OK);
            {
                int ok = 0;
                for (int k = 0; k < 300 && !ok; k++) {
                    secnet_relay_poll(mrelay, 5);
                    if (secnet_connection_recv(c[left[1]], buf, sizeof(buf), 2, &got) == SECNET_OK) {
                        assert(got == 4 && memcmp(buf, "left", 4) == 0);
                        ok = 1;
                    }
                    assert(secnet_connection_recv(c[0], buf, sizeof(buf), 1, &got) != SECNET_OK);
                    sleep_ms(1);
                }
                assert(ok);
            }
            (void)other;
        }
        for (i = 0; i < 4; i++) {
            secnet_connection_close(c[i]);
        }
        secnet_relay_stop(mrelay);
    }

    /* Capacity: relay with max_pairs=1 rejects an extra unpaired client. */
    {
        secnet_relay_t *crelay = NULL;
        secnet_relay_config_t crc;
        secnet_connection_t *p1 = NULL, *p2 = NULL, *p3 = NULL;
        uint16_t cport = 0;
        char buf[32];
        size_t got = 0;
        int closed = 0;

        secnet_relay_config_init(&crc);
        crc.bind_host = "127.0.0.1";
        crc.max_pairs = 1;
        for (uint32_t p = 48900; p < 49000 && crelay == NULL; p++) {
            crc.port = (uint16_t)p;
            if (secnet_relay_start(ctx, &crc, &crelay) == SECNET_OK) {
                cport = (uint16_t)p;
            }
        }
        assert(crelay != NULL);
        ep.port = cport;
        assert(secnet_connection_connect_relay(ctx, &ep, "crowd", 2000, &p1) == SECNET_OK);
        assert(secnet_connection_connect_relay(ctx, &ep, "crowd", 2000, &p2) == SECNET_OK);
        for (int k = 0; k < 30; k++) {
            secnet_relay_poll(crelay, 5);
        }
        /* Third client: relay has no free half; it is accepted then immediately closed. */
        assert(secnet_connection_connect_relay(ctx, &ep, "crowd", 2000, &p3) == SECNET_OK);
        for (int k = 0; k < 300 && !closed; k++) {
            size_t sent = 0;
            secnet_relay_poll(crelay, 2);
            if (secnet_connection_send(p3, "x", 1, 5, &sent) != SECNET_OK) {
                closed = 1;
                break;
            }
            if (secnet_connection_recv(p3, buf, sizeof(buf), 2, &got) != SECNET_OK &&
                secnet_connection_state(p3) != SECNET_CONN_OPEN) {
                closed = 1;
                break;
            }
            sleep_ms(1);
        }
        assert(closed);
        /* The established pair still works. */
        assert(secnet_connection_send(p1, "pair", 4, 2000, &n) == SECNET_OK);
        {
            int ok = 0;
            for (int k = 0; k < 300 && !ok; k++) {
                secnet_relay_poll(crelay, 5);
                if (secnet_connection_recv(p2, buf, sizeof(buf), 2, &got) == SECNET_OK) {
                    assert(got == 4 && memcmp(buf, "pair", 4) == 0);
                    ok = 1;
                }
                sleep_ms(1);
            }
            assert(ok);
        }
        secnet_connection_close(p1);
        secnet_connection_close(p2);
        secnet_connection_close(p3);
        secnet_relay_stop(crelay);
    }

    secnet_destroy(ctx);
    printf("Relay test OK\n");
    return 0;
}
