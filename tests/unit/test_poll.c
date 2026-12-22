#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif
#include "secnet/secnet.h"
#include "test_compat.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#ifndef _WIN32
#include <time.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#endif

static uint64_t now_ms(void) { return secnet_test_now_ms(); }

int main(void) {
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_discovery_t *disc = NULL;
    secnet_discovery_config_t dcfg;
    uint16_t dport;

    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);

    /* context_poll(0) is non-blocking. */
    {
        uint64_t t0 = now_ms();
        for (int i = 0; i < 1000; i++) {
            assert(secnet_context_poll(ctx, 0) == SECNET_OK);
        }
        assert(now_ms() - t0 < 3000); /* macOS CI can be slow; still far below blocking 2000*timeout */
    }

    /* discovery_poll(0) is non-blocking and still processes queued datagrams. */
    secnet_discovery_config_init(&dcfg);
    dcfg.peer_id = "poll-test";
    dcfg.announce_interval_ms = 60000;
    dcfg.peer_ttl_ms = 5000;
    dport = 48540;
    for (;;) {
        secnet_status_t st;
        dcfg.discovery_port = dport;
        st = secnet_discovery_start(ctx, &dcfg, NULL, NULL, &disc);
        if (st == SECNET_OK) {
            break;
        }
        dport++;
        assert(dport < 48600);
    }
    {
        uint64_t t0 = now_ms();
        for (int i = 0; i < 2000; i++) {
            assert(secnet_discovery_poll(disc, 0) == SECNET_OK);
        }
        assert(now_ms() - t0 < 3000); /* macOS CI can be slow; still far below blocking 2000*timeout */
    }
    {
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in to;
        uint8_t pkt[16];
        secnet_discovered_peer_t peers[4];
        size_t count = 0;
        assert(fd >= 0);
        memset(&to, 0, sizeof(to));
        to.sin_family = AF_INET;
        to.sin_port = htons(dport);
        assert(secnet_test_pton_v4("127.0.0.1", &to.sin_addr));
        memcpy(pkt, "SNPD", 4);
        pkt[4] = 1;
        pkt[5] = 1;
        pkt[6] = 0x13;
        pkt[7] = 0xa8;
        pkt[8] = 3;
        memcpy(pkt + 9, "pne", 3);
        assert(sendto(fd, (const char *)pkt, 12, 0, (struct sockaddr *)&to, sizeof(to)) == 12);
        /* Give loopback time to deliver, then one non-blocking poll must ingest. */
        for (int i = 0; i < 50; i++) {
            assert(secnet_discovery_poll(disc, 0) == SECNET_OK);
            assert(secnet_discovery_get_peers(disc, peers, 4, &count) == SECNET_OK);
            if (count > 0) {
                break;
            }
            secnet_test_sleep_ms(1);
        }
        assert(count == 1);
        assert(strcmp(peers[0].peer_id, "pne") == 0);
        assert(peers[0].endpoint.port == 5032);
        secnet_test_close_socket(fd);
    }
    /* Positive timeout with no data returns after roughly the timeout. */
    {
        uint64_t t0 = now_ms();
        assert(secnet_discovery_poll(disc, 50) == SECNET_OK);
        assert(now_ms() - t0 >= 40);
    }

    secnet_discovery_stop(disc);
    secnet_destroy(ctx);
    printf("Poll contract OK\n");
    return 0;
}
