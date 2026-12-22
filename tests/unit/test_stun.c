#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#include "secnet/secnet.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <sys/wait.h>
#include <time.h>

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

static void init_result(secnet_stun_result_t *r) {
    memset(r, 0, sizeof(*r));
    r->struct_size = sizeof(*r);
    r->abi_version = SECNET_ABI_VERSION;
}

/* mode: 0=normal (MAPPED + XOR-MAPPED IPv4), 1=error response, 2=truncated,
 *       3=wrong transaction id (must be ignored -> timeout) */
static void fake_server(int port, int mode) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in addr, from;
    socklen_t fl = sizeof(from);
    uint8_t req[64], resp[128];
    ssize_t n;
    assert(fd >= 0);
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    assert(inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1);
    assert(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    n = recvfrom(fd, req, sizeof(req), 0, (struct sockaddr *)&from, &fl);
    assert(n >= 20);
    assert(((req[0] << 8) | req[1]) == 0x0001);
    assert(((uint32_t)req[4] << 24 | (uint32_t)req[5] << 16 |
            (uint32_t)req[6] << 8 | req[7]) == 0x2112A442u);
    memset(resp, 0, sizeof(resp));
    if (mode == 8) {
        /* error response with wrong transaction id: must be ignored */
        put16(resp, 0x0111);
        put16(resp + 2, 0);
        put32(resp + 4, 0x2112A442u);
        memcpy(resp + 8, req + 8, 12);
        resp[8] ^= 0xFF;
        sendto(fd, resp, 20, 0, (struct sockaddr *)&from, fl);
    } else if (mode == 6) {
        /* bad magic cookie: must be ignored by client */
        put16(resp, 0x0101);
        put16(resp + 2, 12);
        put32(resp + 4, 0xDEADBEEFu);
        memcpy(resp + 8, req + 8, 12);
        sendto(fd, resp, 20, 0, (struct sockaddr *)&from, fl);
    } else if (mode == 1) {
        put16(resp, 0x0111);
        put16(resp + 2, 0);
        put32(resp + 4, 0x2112A442u);
        memcpy(resp + 8, req + 8, 12);
        sendto(fd, resp, 20, 0, (struct sockaddr *)&from, fl);
    } else {
        uint16_t mapped_port = 34567;
        uint8_t ip[4] = { 203, 0, 113, 7 };
        uint8_t xip[4];
        uint8_t cookie[4];
        uint16_t xport;
        size_t off = 20;
        put16(resp, 0x0101);
        put32(resp + 4, 0x2112A442u);
        memcpy(resp + 8, req + 8, 12);
        if (mode == 3) {
            resp[8] ^= 0xFF;
        }
        /* XOR-MAPPED-ADDRESS (type 0x0020, len 8) */
        put16(resp + off, 0x0020);
        put16(resp + off + 2, 8);
        resp[off + 4] = 0;
        resp[off + 5] = 1;
        xport = (uint16_t)(mapped_port ^ (uint16_t)(0x2112A442u >> 16));
        put16(resp + off + 6, xport);
        put32(cookie, 0x2112A442u);
        for (int i = 0; i < 4; i++) xip[i] = ip[i] ^ cookie[i];
        memcpy(resp + off + 8, xip, 4);
        off += 12;
        /* MAPPED-ADDRESS (type 0x0001, len 8) */
        put16(resp + off, 0x0001);
        put16(resp + off + 2, 8);
        resp[off + 4] = 0;
        resp[off + 5] = 1;
        put16(resp + off + 6, mapped_port);
        memcpy(resp + off + 8, ip, 4);
        off += 12;
        if (mode == 4) {
            /* XOR-MAPPED-ADDRESS IPv6: 2001:db8::1, port 40000 */
            uint8_t v6[16] = {0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,0x01};
            uint8_t mask[16];
            uint16_t xport = (uint16_t)(40000 ^ (uint16_t)(0x2112A442u >> 16));
            size_t o = 20;
            memset(resp, 0, sizeof(resp));
            put16(resp, 0x0101);
            put32(resp + 4, 0x2112A442u);
            memcpy(resp + 8, req + 8, 12);
            put16(resp + o, 0x0020);
            put16(resp + o + 2, 20);
            resp[o + 4] = 0;
            resp[o + 5] = 2;
            put16(resp + o + 6, xport);
            put32(mask, 0x2112A442u);
            memcpy(mask + 4, req + 8, 12);
            for (int i = 0; i < 16; i++) resp[o + 8 + i] = v6[i] ^ mask[i];
            o += 4 + 20;
            put16(resp + 2, (uint16_t)(o - 20));
            sendto(fd, resp, o, 0, (struct sockaddr *)&from, fl);
        } else if (mode == 5) {
            /* attribute length overruns message */
            put16(resp + 2, 12);
            put16(resp + 20, 0x0020);
            put16(resp + 22, 40);
            sendto(fd, resp, 32, 0, (struct sockaddr *)&from, fl);
        } else if (mode == 7) {
            /* duplicate conflicting MAPPED attrs: last valid one wins */
            size_t o = 20;
            memset(resp, 0, sizeof(resp));
            put16(resp, 0x0101);
            put32(resp + 4, 0x2112A442u);
            memcpy(resp + 8, req + 8, 12);
            put16(resp + o, 0x0001); put16(resp + o + 2, 8);
            resp[o + 4] = 0; resp[o + 5] = 1; put16(resp + o + 6, 1111);
            { uint8_t a[4] = {10,0,0,1}; memcpy(resp + o + 8, a, 4); }
            o += 12;
            put16(resp + o, 0x0001); put16(resp + o + 2, 8);
            resp[o + 4] = 0; resp[o + 5] = 1; put16(resp + o + 6, 2222);
            { uint8_t b[4] = {10,0,0,2}; memcpy(resp + o + 8, b, 4); }
            o += 12;
            put16(resp + 2, (uint16_t)(o - 20));
            sendto(fd, resp, o, 0, (struct sockaddr *)&from, fl);
        } else if (mode == 2) {
            put16(resp + 2, 40); /* declares more than sent */
            sendto(fd, resp, 24, 0, (struct sockaddr *)&from, fl);
        } else {
            put16(resp + 2, (uint16_t)(off - 20));
            sendto(fd, resp, off, 0, (struct sockaddr *)&from, fl);
        }
    }
    close(fd);
    _exit(0);
}

static void fake_server6(int port) {
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sockaddr_in6 addr, from;
    socklen_t fl = sizeof(from);
    uint8_t req[64], resp[128];
    ssize_t n;
    assert(fd >= 0);
    {
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_port = htons((uint16_t)port);
    assert(inet_pton(AF_INET6, "::1", &addr.sin6_addr) == 1);
    assert(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    n = recvfrom(fd, req, sizeof(req), 0, (struct sockaddr *)&from, &fl);
    assert(n >= 20);
    {
        uint8_t ip[4] = {198, 51, 100, 9};
        uint8_t xip[4];
        uint8_t cookie[4];
        uint16_t xport = (uint16_t)(54321 ^ (uint16_t)(0x2112A442u >> 16));
        size_t o = 20;
        memset(resp, 0, sizeof(resp));
        put16(resp, 0x0101);
        put32(resp + 4, 0x2112A442u);
        memcpy(resp + 8, req + 8, 12);
        put16(resp + o, 0x0020);
        put16(resp + o + 2, 8);
        resp[o + 4] = 0;
        resp[o + 5] = 1;
        put16(resp + o + 6, xport);
        put32(cookie, 0x2112A442u);
        for (int i = 0; i < 4; i++) xip[i] = ip[i] ^ cookie[i];
        memcpy(resp + o + 8, xip, 4);
        o += 12;
        put16(resp + 2, (uint16_t)(o - 20));
        sendto(fd, resp, o, 0, (struct sockaddr *)&from, fl);
    }
    close(fd);
    _exit(0);
}

int main(void) {
    secnet_endpoint_t ep;
    secnet_stun_result_t r;
    secnet_status_t st;
    int status = 0;

    setvbuf(stdout, NULL, _IONBF, 0);
    /* Invalid args */
    init_result(&r);
    assert(secnet_stun_binding(NULL, 1000, &r) == SECNET_ERR_INVALID_ARGUMENT);
    memset(&ep, 0, sizeof(ep));
    assert(secnet_stun_binding(&ep, 1000, &r) == SECNET_ERR_INVALID_ARGUMENT);
    strcpy(ep.host, "127.0.0.1");
    ep.port = 0;
    assert(secnet_stun_binding(&ep, 1000, &r) == SECNET_ERR_INVALID_ARGUMENT);
    ep.port = 3478;
    r.struct_size = 0;
    assert(secnet_stun_binding(&ep, 1000, &r) == SECNET_ERR_INVALID_ARGUMENT);
    init_result(&r);

    /* Normal Binding round trip */
    {
        pid_t pid;
        int port = 49311;
        strcpy(ep.host, "127.0.0.1");
        ep.port = (uint16_t)port;
        pid = fork();
        assert(pid >= 0);
        if (pid == 0) fake_server(port, 0);
        st = secnet_stun_binding(&ep, 2000, &r);
        assert(st == SECNET_OK);
        assert(r.mapped_present && r.xor_mapped_present);
        assert(strcmp(r.mapped_addr, "203.0.113.7") == 0);
        assert(r.mapped_port == 34567);
        assert(strcmp(r.xor_mapped_addr, "203.0.113.7") == 0);
        assert(r.xor_mapped_port == 34567);
        waitpid(pid, &status, 0);
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    /* Error response */
    {
        pid_t pid;
        int port = 49312;
        ep.port = (uint16_t)port;
        init_result(&r);
        pid = fork();
        assert(pid >= 0);
        if (pid == 0) fake_server(port, 1);
        st = secnet_stun_binding(&ep, 1500, &r);
        assert(st == SECNET_ERR_AUTH);
        waitpid(pid, &status, 0);
    }
    /* Truncated length */
    {
        pid_t pid;
        int port = 49313;
        ep.port = (uint16_t)port;
        init_result(&r);
        pid = fork();
        assert(pid >= 0);
        if (pid == 0) fake_server(port, 2);
        st = secnet_stun_binding(&ep, 1500, &r);
        assert(st == SECNET_ERR_IO);
        waitpid(pid, &status, 0);
    }
    /* Wrong transaction id ignored -> timeout */
    {
        pid_t pid;
        int port = 49314;
        ep.port = (uint16_t)port;
        init_result(&r);
        pid = fork();
        assert(pid >= 0);
        if (pid == 0) fake_server(port, 3);
        st = secnet_stun_binding(&ep, 700, &r);
        assert(st == SECNET_ERR_TIMEOUT);
        waitpid(pid, &status, 0);
    }
    /* No server -> timeout or ICMP-driven IO */
    {
        ep.port = 49315;
        init_result(&r);
        st = secnet_stun_binding(&ep, 300, &r);
        assert(st == SECNET_ERR_TIMEOUT || st == SECNET_ERR_IO);
    }
    /* IPv6 XOR-MAPPED decode (family 2) */
    {
        pid_t pid;
        int port = 49316;
        ep.port = (uint16_t)port;
        init_result(&r);
        pid = fork();
        assert(pid >= 0);
        if (pid == 0) fake_server(port, 4);
        st = secnet_stun_binding(&ep, 1500, &r);
        assert(st == SECNET_OK);
        assert(r.xor_mapped_present);
        assert(strcmp(r.xor_mapped_addr, "2001:db8::1") == 0);
        assert(r.xor_mapped_port == 40000);
        waitpid(pid, &status, 0);
    }
    /* Attribute length overruns message -> IO (fail closed) */
    {
        pid_t pid;
        int port = 49317;
        ep.port = (uint16_t)port;
        init_result(&r);
        pid = fork();
        assert(pid >= 0);
        if (pid == 0) fake_server(port, 5);
        st = secnet_stun_binding(&ep, 1500, &r);
        assert(st == SECNET_ERR_IO);
        waitpid(pid, &status, 0);
    }
    /* Bad magic cookie ignored -> timeout */
    {
        pid_t pid;
        int port = 49318;
        ep.port = (uint16_t)port;
        init_result(&r);
        pid = fork();
        assert(pid >= 0);
        if (pid == 0) fake_server(port, 6);
        st = secnet_stun_binding(&ep, 600, &r);
        assert(st == SECNET_ERR_TIMEOUT);
        waitpid(pid, &status, 0);
    }
    /* Duplicate conflicting attrs: deterministic (last valid wins), no crash */
    {
        pid_t pid;
        int port = 49319;
        ep.port = (uint16_t)port;
        init_result(&r);
        pid = fork();
        assert(pid >= 0);
        if (pid == 0) fake_server(port, 7);
        st = secnet_stun_binding(&ep, 1500, &r);
        assert(st == SECNET_OK);
        assert(r.mapped_present && strcmp(r.mapped_addr, "10.0.0.2") == 0);
        assert(r.mapped_port == 2222);
        waitpid(pid, &status, 0);
    }
    /* Spoofed error response with wrong txid ignored -> timeout */
    {
        pid_t pid;
        int port = 49320;
        ep.port = (uint16_t)port;
        init_result(&r);
        pid = fork();
        assert(pid >= 0);
        if (pid == 0) fake_server(port, 8);
        st = secnet_stun_binding(&ep, 600, &r);
        assert(st == SECNET_ERR_TIMEOUT);
        waitpid(pid, &status, 0);
    }
    /* IPv6 transport to an IPv4-mapped response (dual-stack STUN server) */
    {
        pid_t pid;
        int port = 49321;
        snprintf(ep.host, sizeof(ep.host), "::1");
        ep.port = (uint16_t)port;
        init_result(&r);
        pid = fork();
        assert(pid >= 0);
        if (pid == 0) fake_server6(port);
        st = secnet_stun_binding(&ep, 2000, &r);
        assert(st == SECNET_OK);
        assert(r.xor_mapped_present);
        assert(strcmp(r.xor_mapped_addr, "198.51.100.9") == 0);
        assert(r.xor_mapped_port == 54321);
        waitpid(pid, &status, 0);
    }
    printf("STUN binding tests OK\n");
    return 0;
}
#else
static void fake_server6(int port) {
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sockaddr_in6 addr, from;
    socklen_t fl = sizeof(from);
    uint8_t req[64], resp[128];
    ssize_t n;
    assert(fd >= 0);
    {
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_port = htons((uint16_t)port);
    assert(inet_pton(AF_INET6, "::1", &addr.sin6_addr) == 1);
    assert(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    n = recvfrom(fd, req, sizeof(req), 0, (struct sockaddr *)&from, &fl);
    assert(n >= 20);
    {
        uint8_t ip[4] = {198, 51, 100, 9};
        uint8_t xip[4];
        uint8_t cookie[4];
        uint16_t xport = (uint16_t)(54321 ^ (uint16_t)(0x2112A442u >> 16));
        size_t o = 20;
        memset(resp, 0, sizeof(resp));
        put16(resp, 0x0101);
        put32(resp + 4, 0x2112A442u);
        memcpy(resp + 8, req + 8, 12);
        put16(resp + o, 0x0020);
        put16(resp + o + 2, 8);
        resp[o + 4] = 0;
        resp[o + 5] = 1;
        put16(resp + o + 6, xport);
        put32(cookie, 0x2112A442u);
        for (int i = 0; i < 4; i++) xip[i] = ip[i] ^ cookie[i];
        memcpy(resp + o + 8, xip, 4);
        o += 12;
        put16(resp + 2, (uint16_t)(o - 20));
        sendto(fd, resp, o, 0, (struct sockaddr *)&from, fl);
    }
    close(fd);
    _exit(0);
}

int main(void) { return 0; }
#endif
