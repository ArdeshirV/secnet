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
#include <unistd.h>
#elif defined(__MINGW32__)
#include <ws2tcpip.h>
#endif

static void sleep_ms(unsigned ms) { secnet_test_sleep_ms(ms); }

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

#if !defined(__APPLE__)
    /* On BSD/macOS two UDP sockets bound to the same port via SO_REUSEPORT
     * load-balance loopback traffic to one socket, so same-host dual-instance
     * mutual discovery is not guaranteed; the raw-packet and single-receiver
     * tests below cover macOS discovery delivery. */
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
#else
    (void)fa; (void)fb;
    assert(secnet_discovery_announce(da) == SECNET_OK);
    assert(secnet_discovery_announce(db) == SECNET_OK);
    assert(secnet_discovery_poll(da, 10) == SECNET_OK);
    assert(secnet_discovery_poll(db, 10) == SECNET_OK);
#endif

    secnet_discovery_stop(da);
    secnet_discovery_stop(db);

    /* TTL expiry: small TTL, one announcement, then silence.
     * Uses a single discovery receiver plus a raw UDP SNPD sender so the test
     * is deterministic on BSD/macOS where SO_REUSEPORT load-balances
     * same-port sockets. */
    {
        secnet_discovery_t *dr = NULL;
        secnet_discovery_config_t dcfg;
        found_t fr;
        uint16_t ttl_port = 48511;
        int fd;
        struct sockaddr_in to;
        uint8_t pkt[32];

        memset(&fr, 0, sizeof(fr));
        secnet_discovery_config_init(&dcfg);
        dcfg.discovery_port = ttl_port;
        dcfg.service_port = 5012;
        dcfg.peer_id = "ttl-receiver";
        dcfg.announce_interval_ms = 60000;
        dcfg.peer_ttl_ms = 120;
        assert(secnet_discovery_start(ctx_b, &dcfg, on_peer, &fr, &dr) == SECNET_OK);

        fd = socket(AF_INET, SOCK_DGRAM, 0);
        assert(fd >= 0);
        memset(&to, 0, sizeof(to));
        to.sin_family = AF_INET;
        to.sin_port = htons(ttl_port);
        assert(secnet_test_pton_v4("127.0.0.1", &to.sin_addr));

        memcpy(pkt, "SNPD", 4);
        pkt[4] = 1;
        pkt[5] = 1;
        pkt[6] = (uint8_t)(5011 >> 8);
        pkt[7] = (uint8_t)(5011 & 0xff);
        pkt[8] = 10;
        memcpy(pkt + 9, "ttl-sender", 10);
        assert(sendto(fd, (const char *)pkt, 19, 0, (struct sockaddr *)&to, sizeof(to)) == 19);
        for (int i = 0; i < 50 && fr.calls == 0; i++) {
            assert(secnet_discovery_poll(dr, 20) == SECNET_OK);
        }
        assert(fr.calls >= 1);
        assert(secnet_discovery_get_peers(dr, peers, 4, &count) == SECNET_OK);
        assert(count == 1);

        sleep_ms(250);
        assert(secnet_discovery_get_peers(dr, peers, 4, &count) == SECNET_OK);
        assert(count == 0);
        assert(secnet_discovery_poll(dr, 10) == SECNET_OK);
        assert(secnet_discovery_get_peers(dr, peers, 4, &count) == SECNET_OK);
        assert(count == 0);

        secnet_test_close_socket(fd);
        secnet_discovery_stop(dr);
    }

    /* Malformed packet robustness: bad magic, truncated, version, lengths, NUL, self id. */
    {
        secnet_discovery_t *dr = NULL;
        secnet_discovery_config_t dcfg;
        found_t fr;
        uint16_t dport = 48530;
        int fd;
        struct sockaddr_in to;
        uint8_t pkt[64];
        size_t count = 0;
        secnet_discovered_peer_t peers[4];

        memset(&fr, 0, sizeof(fr));
        secnet_discovery_config_init(&dcfg);
        dcfg.discovery_port = dport;
        dcfg.service_port = 5031;
        dcfg.peer_id = "rx";
        dcfg.announce_interval_ms = 60000;
        assert(secnet_discovery_start(ctx_b, &dcfg, on_peer, &fr, &dr) == SECNET_OK);

        fd = socket(AF_INET, SOCK_DGRAM, 0);
        assert(fd >= 0);
        memset(&to, 0, sizeof(to));
        to.sin_family = AF_INET;
        to.sin_port = htons(dport);
        assert(secnet_test_pton_v4("127.0.0.1", &to.sin_addr));

        /* 1: garbage */
        memcpy(pkt, "GARBAGE", 7);
        assert(sendto(fd, (const char *)pkt, 7, 0, (struct sockaddr *)&to, sizeof(to)) == 7);
        assert(secnet_discovery_poll(dr, 200) == SECNET_OK);
        /* 2: truncated SNPD header */
        memcpy(pkt, "SNPD", 4);
        assert(sendto(fd, (const char *)pkt, 4, 0, (struct sockaddr *)&to, sizeof(to)) == 4);
        assert(secnet_discovery_poll(dr, 200) == SECNET_OK);
        /* 3: wrong version */
        memcpy(pkt, "SNPD", 4);
        pkt[4] = 9;
        pkt[5] = 1;
        pkt[6] = 0;
        pkt[7] = 80;
        pkt[8] = 3;
        memcpy(pkt + 9, "abc", 3);
        assert(sendto(fd, (const char *)pkt, 12, 0, (struct sockaddr *)&to, sizeof(to)) == 12);
        assert(secnet_discovery_poll(dr, 200) == SECNET_OK);
        /* 4: name_len 0 */
        memcpy(pkt, "SNPD", 4);
        pkt[4] = 1;
        pkt[5] = 1;
        pkt[6] = 0;
        pkt[7] = 80;
        pkt[8] = 0;
        assert(sendto(fd, (const char *)pkt, 9, 0, (struct sockaddr *)&to, sizeof(to)) == 9);
        assert(secnet_discovery_poll(dr, 200) == SECNET_OK);
        /* 5: name_len longer than actual payload */
        memcpy(pkt, "SNPD", 4);
        pkt[4] = 1;
        pkt[5] = 1;
        pkt[6] = 0;
        pkt[7] = 80;
        pkt[8] = 10;
        memcpy(pkt + 9, "ab", 2);
        assert(sendto(fd, (const char *)pkt, 11, 0, (struct sockaddr *)&to, sizeof(to)) == 11);
        assert(secnet_discovery_poll(dr, 200) == SECNET_OK);
        /* 6: embedded NUL in peer_id */
        memcpy(pkt, "SNPD", 4);
        pkt[4] = 1;
        pkt[5] = 1;
        pkt[6] = 0;
        pkt[7] = 80;
        pkt[8] = 3;
        memcpy(pkt + 9, "a\0b", 3);
        assert(sendto(fd, (const char *)pkt, 12, 0, (struct sockaddr *)&to, sizeof(to)) == 12);
        assert(secnet_discovery_poll(dr, 200) == SECNET_OK);
        /* 7: self id ignored */
        memcpy(pkt, "SNPD", 4);
        pkt[4] = 1;
        pkt[5] = 1;
        pkt[6] = 0;
        pkt[7] = 80;
        pkt[8] = 2;
        memcpy(pkt + 9, "rx", 2);
        assert(sendto(fd, (const char *)pkt, 11, 0, (struct sockaddr *)&to, sizeof(to)) == 11);
        assert(secnet_discovery_poll(dr, 200) == SECNET_OK);
        assert(secnet_discovery_get_peers(dr, peers, 4, &count) == SECNET_OK);
        assert(count == 0);

        /* 8: valid packet accepted */
        memcpy(pkt, "SNPD", 4);
        pkt[4] = 1;
        pkt[5] = 1;
        pkt[6] = 0x13;
        pkt[7] = 0xa7;
        pkt[8] = 5;
        memcpy(pkt + 9, "ember", 5);
        assert(sendto(fd, (const char *)pkt, 14, 0, (struct sockaddr *)&to, sizeof(to)) == 14);
        for (int k = 0; k < 10 && count == 0; k++) {
            assert(secnet_discovery_poll(dr, 100) == SECNET_OK);
            assert(secnet_discovery_get_peers(dr, peers, 4, &count) == SECNET_OK);
        }
        assert(count == 1);
        assert(strcmp(peers[0].peer_id, "ember") == 0);
        assert(peers[0].endpoint.port == 5031);

        /* Bounded pseudo-random packet sweep: malformed traffic must never crash
         * or register false peers (all random packets carry a bad version). */
        {
            uint32_t state = 0xCAFEBABEu;
            for (int iter = 0; iter < 200; iter++) {
                size_t len;
                state ^= state << 13; state ^= state >> 17; state ^= state << 5;
                len = (size_t)(state % 65u);
                for (size_t j = 0; j < len; j++) {
                    state ^= state << 13; state ^= state >> 17; state ^= state << 5;
                    pkt[j] = (uint8_t)(state & 0xffu);
                }
                if (len >= 5) {
                    memcpy(pkt, "SNPD", 4);
                    pkt[4] = 9; /* invalid version */
                }
                if (len > 0) {
                    assert(sendto(fd, (const char *)pkt, len, 0, (struct sockaddr *)&to, sizeof(to)) == (ssize_t)len);
                }
                assert(secnet_discovery_poll(dr, 2) == SECNET_OK);
                assert(secnet_discovery_get_peers(dr, peers, 4, &count) == SECNET_OK);
                assert(count <= 1);
                if (count == 1) {
                    assert(strcmp(peers[0].peer_id, "ember") == 0);
                }
            }
        }
        secnet_test_close_socket(fd);
        secnet_discovery_stop(dr);
    }

    /* IPv6 discovery: raw SNPD packet over IPv6 loopback reaches the receiver. */
    {
        secnet_discovery_t *dr6 = NULL;
        secnet_discovery_config_t dcfg6;
        uint16_t dport6 = 48540;
        int fd6;
        struct sockaddr_in6 to6;
        uint8_t pkt6[32];
        size_t count6 = 0;
        secnet_discovered_peer_t peers6[4];

        secnet_discovery_config_init(&dcfg6);
        dcfg6.peer_id = "v6rx";
        dcfg6.announce_interval_ms = 60000;
        for (;;) {
            secnet_status_t st6;
            dcfg6.discovery_port = dport6;
            st6 = secnet_discovery_start(ctx_b, &dcfg6, NULL, NULL, &dr6);
            if (st6 == SECNET_OK) break;
            dport6++;
            assert(dport6 < 48600);
        }
        fd6 = socket(AF_INET6, SOCK_DGRAM, 0);
        assert(fd6 >= 0);
        memset(&to6, 0, sizeof(to6));
        to6.sin6_family = AF_INET6;
        to6.sin6_port = htons(dport6);
#ifdef _WIN32
        assert(InetPtonA(AF_INET6, "::1", &to6.sin6_addr) == 1);
#else
        assert(inet_pton(AF_INET6, "::1", &to6.sin6_addr) == 1);
#endif
        memcpy(pkt6, "SNPD", 4);
        pkt6[4] = 1;
        pkt6[5] = 1;
        pkt6[6] = 0x13;
        pkt6[7] = 0xac;
        pkt6[8] = 4;
        memcpy(pkt6 + 9, "v6tx", 4);
        assert(sendto(fd6, (const char *)pkt6, 13, 0, (struct sockaddr *)&to6, sizeof(to6)) == 13);
        for (int k = 0; k < 50 && count6 == 0; k++) {
            assert(secnet_discovery_poll(dr6, 20) == SECNET_OK);
            assert(secnet_discovery_get_peers(dr6, peers6, 4, &count6) == SECNET_OK);
        }
        assert(count6 == 1);
        assert(strcmp(peers6[0].peer_id, "v6tx") == 0);
        assert(strchr(peers6[0].endpoint.host, ':') != NULL);
        assert(peers6[0].endpoint.port == 5036);
        secnet_test_close_socket(fd6);
        secnet_discovery_stop(dr6);
    }

    /* IPv6 malformed packets and repeated discovery cycles. */
    {
        secnet_discovery_t *dr6 = NULL;
        secnet_discovery_config_t dcfg6;
        uint16_t dport6 = 48560;
        int fd6;
        struct sockaddr_in6 to6;
        uint8_t pkt6[64];
        size_t count6 = 0;
        secnet_discovered_peer_t peers6[8];
        uint32_t state = 0x5EED1234u;

        secnet_discovery_config_init(&dcfg6);
        dcfg6.peer_id = "v6rx2";
        dcfg6.announce_interval_ms = 60000;
        for (;;) {
            secnet_status_t st6;
            dcfg6.discovery_port = dport6;
            st6 = secnet_discovery_start(ctx_b, &dcfg6, NULL, NULL, &dr6);
            if (st6 == SECNET_OK) break;
            dport6++;
            assert(dport6 < 48660);
        }
        fd6 = socket(AF_INET6, SOCK_DGRAM, 0);
        assert(fd6 >= 0);
        memset(&to6, 0, sizeof(to6));
        to6.sin6_family = AF_INET6;
        to6.sin6_port = htons(dport6);
#ifdef _WIN32
        assert(InetPtonA(AF_INET6, "::1", &to6.sin6_addr) == 1);
#else
        assert(inet_pton(AF_INET6, "::1", &to6.sin6_addr) == 1);
#endif

        /* Bounded pseudo-random IPv6 payload sweep (bad/absent magic or version). */
        for (int iter = 0; iter < 100; iter++) {
            size_t len;
            state ^= state << 13; state ^= state >> 17; state ^= state << 5;
            len = (size_t)(state % 50u);
            for (size_t j = 0; j < len; j++) {
                state ^= state << 13; state ^= state >> 17; state ^= state << 5;
                pkt6[j] = (uint8_t)(state & 0xffu);
            }
            if (len >= 5 && (iter & 1)) {
                memcpy(pkt6, "SNPD", 4);
                pkt6[4] = 7; /* invalid version */
            }
            if (len > 0) {
                (void)sendto(fd6, (const char *)pkt6, len, 0, (struct sockaddr *)&to6, sizeof(to6));
            }
            assert(secnet_discovery_poll(dr6, 2) == SECNET_OK);
            assert(secnet_discovery_get_peers(dr6, peers6, 8, &count6) == SECNET_OK);
            assert(count6 == 0);
        }

        /* Two distinct IPv6 peers are both kept, duplicates update in place. */
        for (int n = 0; n < 2; n++) {
            size_t plen;
            memcpy(pkt6, "SNPD", 4);
            pkt6[4] = 1;
            pkt6[5] = 1;
            pkt6[6] = 0x13;
            pkt6[7] = (uint8_t)(0xb8 + n);
            pkt6[8] = 4;
            memcpy(pkt6 + 9, n == 0 ? "v6a!" : "v6b!", 4);
            plen = 13;
            for (int rep = 0; rep < 2; rep++) {
                assert(sendto(fd6, (const char *)pkt6, plen, 0, (struct sockaddr *)&to6, sizeof(to6)) == (ssize_t)plen);
                for (int k = 0; k < 50; k++) {
                    assert(secnet_discovery_poll(dr6, 20) == SECNET_OK);
                    assert(secnet_discovery_get_peers(dr6, peers6, 8, &count6) == SECNET_OK);
                    if (count6 >= (size_t)n + 1) {
                        break;
                    }
                }
                assert(count6 == (size_t)n + 1);
            }
        }
        assert(strchr(peers6[0].endpoint.host, ':') != NULL);
        assert(strchr(peers6[1].endpoint.host, ':') != NULL);
        assert(peers6[0].endpoint.port == 5048 && peers6[1].endpoint.port == 5049);
        secnet_test_close_socket(fd6);
        secnet_discovery_stop(dr6);

        /* Repeated discovery start/stop cycles on the same port still work. */
        for (int cycle = 0; cycle < 3; cycle++) {
            secnet_discovery_t *dc = NULL;
            found_t fc;
            uint16_t sport = 5050;
            memset(&fc, 0, sizeof(fc));
            secnet_discovery_config_init(&dcfg6);
            dcfg6.discovery_port = 48580;
            dcfg6.service_port = (uint16_t)(5050 + cycle);
            dcfg6.peer_id = "cycle";
            dcfg6.announce_interval_ms = 60000;
            assert(secnet_discovery_start(ctx_b, &dcfg6, on_peer, &fc, &dc) == SECNET_OK);
            {
                int fd = socket(AF_INET, SOCK_DGRAM, 0);
                struct sockaddr_in to;
                uint8_t pkt[32];
                assert(fd >= 0);
                memset(&to, 0, sizeof(to));
                to.sin_family = AF_INET;
                to.sin_port = htons(48580);
                assert(secnet_test_pton_v4("127.0.0.1", &to.sin_addr));
                memcpy(pkt, "SNPD", 4);
                pkt[4] = 1; pkt[5] = 1;
                pkt[6] = (uint8_t)(sport >> 8);
                pkt[7] = (uint8_t)(sport & 0xff);
                pkt[8] = 4; memcpy(pkt + 9, "peer", 4);
                assert(sendto(fd, (const char *)pkt, 13, 0, (struct sockaddr *)&to, sizeof(to)) == 13);
                assert(secnet_discovery_poll(dc, 100) == SECNET_OK);
                assert(fc.calls == 1);
                assert(fc.last.endpoint.port == sport);
                secnet_test_close_socket(fd);
            }
            secnet_discovery_stop(dc);
        }

        /* Invalid configuration rejected. */
        {
            secnet_discovery_t *bad = NULL;
            secnet_discovery_config_init(&dcfg6);
            dcfg6.discovery_port = 48581;
            dcfg6.peer_id = NULL;
            assert(secnet_discovery_start(ctx_b, &dcfg6, NULL, NULL, &bad) == SECNET_ERR_INVALID_ARGUMENT);
            dcfg6.peer_id = "x";
            dcfg6.peer_ttl_ms = 0;
            assert(secnet_discovery_start(ctx_b, &dcfg6, NULL, NULL, &bad) == SECNET_ERR_INVALID_ARGUMENT);
            dcfg6.peer_ttl_ms = 1000;
            dcfg6.discovery_port = 0;
            assert(secnet_discovery_start(ctx_b, &dcfg6, NULL, NULL, &bad) == SECNET_ERR_INVALID_ARGUMENT);
        }
    }

    secnet_destroy(ctx_a);
    secnet_destroy(ctx_b);
    printf("Discovery test OK\n");
    return 0;
}
