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

    secnet_destroy(ctx);
    printf("Relay test OK\n");
    return 0;
}
