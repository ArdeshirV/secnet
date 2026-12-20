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

typedef struct found {
    int calls;
    secnet_discovered_peer_t last;
} found_t;

static void on_peer(void *ud, const secnet_discovered_peer_t *p, int is_new) {
    found_t *f = (found_t *)ud;
    (void)is_new;
    f->calls++;
    f->last = *p;
}

int main(void) {
    secnet_config_t cfg;
    secnet_context_t *ctx_a = NULL;
    secnet_context_t *ctx_b = NULL;
    secnet_discovery_t *da = NULL;
    secnet_discovery_t *db = NULL;
    secnet_discovery_config_t dc;
    found_t fa, fb;
    secnet_discovered_peer_t peers[4];
    size_t count = 0;
    uint16_t port = 48501;

    memset(&fa, 0, sizeof(fa));
    memset(&fb, 0, sizeof(fb));

    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx_a) == SECNET_OK);
    assert(secnet_start(ctx_a) == SECNET_OK);
    assert(secnet_create(&cfg, &ctx_b) == SECNET_OK);
    assert(secnet_start(ctx_b) == SECNET_OK);

    secnet_discovery_config_init(&dc);
    dc.discovery_port = port;
    dc.service_port = 5001;
    dc.peer_id = "peer-a";
    dc.announce_interval_ms = 100;
    dc.peer_ttl_ms = 2000;
    assert(secnet_discovery_start(ctx_a, &dc, on_peer, &fa, &da) == SECNET_OK);

    dc.service_port = 5002;
    dc.peer_id = "peer-b";
    assert(secnet_discovery_start(ctx_b, &dc, on_peer, &fb, &db) == SECNET_OK);

    for (int i = 0; i < 50 && (fa.calls == 0 || fb.calls == 0); i++) {
        assert(secnet_discovery_announce(da) == SECNET_OK);
        assert(secnet_discovery_announce(db) == SECNET_OK);
        assert(secnet_discovery_poll(da, 20) == SECNET_OK);
        assert(secnet_discovery_poll(db, 20) == SECNET_OK);
        sleep_ms(10);
    }
    assert(fb.calls >= 1);
    assert(strcmp(fb.last.peer_id, "peer-a") == 0);
    assert(fb.last.endpoint.port == 5001);
    assert(strlen(fb.last.endpoint.host) > 0);
    assert(fa.calls >= 1);
    assert(strcmp(fa.last.peer_id, "peer-b") == 0);
    assert(fa.last.endpoint.port == 5002);

    assert(secnet_discovery_get_peers(da, peers, 4, &count) == SECNET_OK);
    assert(count == 1);
    assert(strcmp(peers[0].peer_id, "peer-b") == 0);
    assert(secnet_discovery_get_peers(db, peers, 4, &count) == SECNET_OK);
    assert(count == 1);
    assert(strcmp(peers[0].peer_id, "peer-a") == 0);

    /* Duplicate suppression: repeated announcements keep one entry. */
    {
        int before = fb.calls;
        assert(secnet_discovery_announce(da) == SECNET_OK);
        assert(secnet_discovery_poll(db, 200) == SECNET_OK);
        assert(secnet_discovery_get_peers(db, peers, 4, &count) == SECNET_OK);
        assert(count == 1);
        (void)before;
    }

    secnet_discovery_stop(da);
    secnet_discovery_stop(db);

    /* TTL expiry: small TTL, one announcement, then silence. */
    {
        secnet_discovery_t *dt = NULL;
        secnet_discovery_t *dr = NULL;
        secnet_discovery_config_t dcfg;
        found_t fr;
        uint16_t ttl_port = 48511;

        memset(&fr, 0, sizeof(fr));
        secnet_discovery_config_init(&dcfg);
        dcfg.discovery_port = ttl_port;
        dcfg.service_port = 5011;
        dcfg.peer_id = "ttl-sender";
        dcfg.announce_interval_ms = 50;
        dcfg.peer_ttl_ms = 120;
        assert(secnet_discovery_start(ctx_a, &dcfg, NULL, NULL, &dt) == SECNET_OK);
        dcfg.service_port = 5012;
        dcfg.peer_id = "ttl-receiver";
        dcfg.announce_interval_ms = 60000;
        dcfg.peer_ttl_ms = 120;
        assert(secnet_discovery_start(ctx_b, &dcfg, on_peer, &fr, &dr) == SECNET_OK);

        assert(secnet_discovery_announce(dt) == SECNET_OK);
        assert(secnet_discovery_poll(dr, 300) == SECNET_OK);
        assert(fr.calls >= 1);
        assert(secnet_discovery_get_peers(dr, peers, 4, &count) == SECNET_OK);
        assert(count == 1);

        sleep_ms(250);
        assert(secnet_discovery_get_peers(dr, peers, 4, &count) == SECNET_OK);
        assert(count == 0);
        assert(secnet_discovery_poll(dr, 10) == SECNET_OK);
        assert(secnet_discovery_get_peers(dr, peers, 4, &count) == SECNET_OK);
        assert(count == 0);

        secnet_discovery_stop(dt);
        secnet_discovery_stop(dr);
    }

    secnet_destroy(ctx_a);
    secnet_destroy(ctx_b);
    printf("Discovery test OK\n");
    return 0;
}
