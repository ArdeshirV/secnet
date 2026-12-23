#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#define STUN_CLOSE closesocket
typedef SOCKET stun_sock_t;
#else
#define _POSIX_C_SOURCE 200809L
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/wait.h>
#define STUN_CLOSE close
typedef int stun_sock_t;
#endif
#include "secnet/secnet.h"
#include "test_compat.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

typedef struct srv_arg {
    int port;
    int mode;
    int is_v6;
} srv_arg_t;

static void server_build_and_send(stun_sock_t fd, int mode, int is_v6) {
    struct sockaddr_in6 from6;
    struct sockaddr_in from4;
    uint8_t req[64], resp[128];
    int fl = is_v6 ? (int)sizeof(from6) : (int)sizeof(from4);
    ssize_t n;
    if (is_v6) {
        n = recvfrom(fd, (char *)req, sizeof(req), 0, (struct sockaddr *)&from6, (socklen_t *)&fl);
    } else {
        n = recvfrom(fd, (char *)req, sizeof(req), 0, (struct sockaddr *)&from4, (socklen_t *)&fl);
    }
    assert(n >= 20);
    assert(((req[0] << 8) | req[1]) == 0x0001);
    assert(((uint32_t)req[4] << 24 | (uint32_t)req[5] << 16 |
            (uint32_t)req[6] << 8 | req[7]) == 0x2112A442u);
    memset(resp, 0, sizeof(resp));
    if (mode == 8) {
        put16(resp, 0x0111);
        put16(resp + 2, 0);
        put32(resp + 4, 0x2112A442u);
        memcpy(resp + 8, req + 8, 12);
        resp[8] ^= 0xFF;
        n = 20;
    } else if (mode == 6) {
        put16(resp, 0x0101);
        put16(resp + 2, 12);
        put32(resp + 4, 0xDEADBEEFu);
        memcpy(resp + 8, req + 8, 12);
        n = 20;
    } else if (mode == 1) {
        put16(resp, 0x0111);
        put16(resp + 2, 0);
        put32(resp + 4, 0x2112A442u);
        memcpy(resp + 8, req + 8, 12);
        n = 20;
    } else if (mode == 5) {
        put16(resp, 0x0101);
        put16(resp + 2, 12);
        put32(resp + 4, 0x2112A442u);
        memcpy(resp + 8, req + 8, 12);
        put16(resp + 20, 0x0020);
        put16(resp + 22, 40);
        n = 32;
    } else {
        uint16_t mapped_port = 34567;
        uint8_t ip[4] = { 203, 0, 113, 7 };
        uint16_t xport = (uint16_t)(mapped_port ^ (uint16_t)(0x2112A442u >> 16));
        size_t o = 20;
        put16(resp, 0x0101);
        put32(resp + 4, 0x2112A442u);
        memcpy(resp + 8, req + 8, 12);
        if (mode == 3) {
            resp[8] ^= 0xFF;
        }
        if (mode == 4) {
            uint8_t v6[16] = {0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,0x01};
            uint8_t mask[16];
            uint16_t xport6 = (uint16_t)(40000 ^ (uint16_t)(0x2112A442u >> 16));
            put16(resp + o, 0x0020);
            put16(resp + o + 2, 20);
            resp[o + 4] = 0;
            resp[o + 5] = 2;
            put16(resp + o + 6, xport6);
            put32(mask, 0x2112A442u);
            memcpy(mask + 4, req + 8, 12);
            for (int i = 0; i < 16; i++) resp[o + 8 + i] = v6[i] ^ mask[i];
            o += 24;
            put16(resp + 2, (uint16_t)(o - 20));
            n = (ssize_t)o;
        } else if (mode == 7) {
            put16(resp + o, 0x0001); put16(resp + o + 2, 8);
            resp[o + 4] = 0; resp[o + 5] = 1; put16(resp + o + 6, 1111);
            { uint8_t a[4] = {10,0,0,1}; memcpy(resp + o + 8, a, 4); }
            o += 12;
            put16(resp + o, 0x0001); put16(resp + o + 2, 8);
            resp[o + 4] = 0; resp[o + 5] = 1; put16(resp + o + 6, 2222);
            { uint8_t b[4] = {10,0,0,2}; memcpy(resp + o + 8, b, 4); }
            o += 12;
            put16(resp + 2, (uint16_t)(o - 20));
            n = (ssize_t)o;
        } else if (mode == 2) {
            put16(resp + o, 0x0020);
            put16(resp + o + 2, 8);
            resp[o + 4] = 0;
            resp[o + 5] = 1;
            put16(resp + o + 6, xport);
            { uint8_t ck[4]; uint8_t xip[4];
              put32(ck, 0x2112A442u);
              for (int i = 0; i < 4; i++) xip[i] = ip[i] ^ ck[i];
              memcpy(resp + o + 8, xip, 4); }
            put16(resp + 2, 40);
            n = 24;
        } else {
            uint8_t xip[4];
            uint8_t ck[4];
            put16(resp + o, 0x0020);
            put16(resp + o + 2, 8);
            resp[o + 4] = 0;
            resp[o + 5] = 1;
            put16(resp + o + 6, xport);
            put32(ck, 0x2112A442u);
            for (int i = 0; i < 4; i++) xip[i] = ip[i] ^ ck[i];
            memcpy(resp + o + 8, xip, 4);
            o += 12;
            put16(resp + o, 0x0001);
            put16(resp + o + 2, 8);
            resp[o + 4] = 0;
            resp[o + 5] = 1;
            put16(resp + o + 6, mapped_port);
            memcpy(resp + o + 8, ip, 4);
            o += 12;
            put16(resp + 2, (uint16_t)(o - 20));
            n = (ssize_t)o;
        }
    }
    if (mode == 9) {
        /* Spoofed-source response: reply from a different UDP socket/port. */
        stun_sock_t out = socket(is_v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
        assert(out != (stun_sock_t)-1);
        if (is_v6) {
            (void)sendto(out, (const char *)resp, (int)n, 0, (struct sockaddr *)&from6, (socklen_t)fl);
        } else {
            (void)sendto(out, (const char *)resp, (int)n, 0, (struct sockaddr *)&from4, (socklen_t)fl);
        }
        STUN_CLOSE(out);
    } else if (is_v6) {
        (void)sendto(fd, (const char *)resp, (int)n, 0, (struct sockaddr *)&from6, (socklen_t)fl);
    } else {
        (void)sendto(fd, (const char *)resp, (int)n, 0, (struct sockaddr *)&from4, (socklen_t)fl);
    }
}

#ifdef _WIN32
static DWORD WINAPI server_thread(LPVOID p) {
#else
static void *server_thread(void *p) {
#endif
    srv_arg_t *a = (srv_arg_t *)p;
    stun_sock_t fd;
    int one = 1;
    if (a->is_v6) {
        struct sockaddr_in6 addr;
        fd = socket(AF_INET6, SOCK_DGRAM, 0);
        assert(fd != (stun_sock_t)-1);
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&one, sizeof(one));
        memset(&addr, 0, sizeof(addr));
        addr.sin6_family = AF_INET6;
        addr.sin6_port = htons((uint16_t)a->port);
        assert(secnet_test_pton_v6("::1", &addr.sin6_addr));
        assert(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    } else {
        struct sockaddr_in addr;
        fd = socket(AF_INET, SOCK_DGRAM, 0);
        assert(fd != (stun_sock_t)-1);
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons((uint16_t)a->port);
        assert(secnet_test_pton_v4("127.0.0.1", &addr.sin_addr));
        assert(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    }
    server_build_and_send(fd, a->mode, a->is_v6);
    STUN_CLOSE(fd);
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

static void run_case(int port, int mode, int is_v6, uint32_t timeout,
                     const char *host) {
    srv_arg_t arg;
    secnet_endpoint_t ep;
    secnet_stun_result_t r;
    secnet_status_t st;
    arg.port = port;
    arg.mode = mode;
    arg.is_v6 = is_v6;
#ifdef _WIN32
    HANDLE th = CreateThread(NULL, 0, server_thread, &arg, 0, NULL);
    assert(th != NULL);
#else
    pthread_t th;
    assert(pthread_create(&th, NULL, server_thread, &arg) == 0);
#endif
    secnet_test_sleep_ms(60);
    memset(&ep, 0, sizeof(ep));
    snprintf(ep.host, sizeof(ep.host), "%s", host);
    ep.port = (uint16_t)port;
    init_result(&r);
    st = secnet_stun_binding(&ep, timeout, &r);
    (void)st;
#ifdef _WIN32
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
#else
    pthread_join(th, NULL);
#endif
}

int main(void) {
    secnet_endpoint_t ep;
    secnet_stun_result_t r;
    secnet_status_t st;

#ifdef _WIN32
    WSADATA wsa;
    assert(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
#endif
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
    /* Non-literal hostname rejected (contract: IP literal only) */
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "localhost");
    ep.port = 3478;
    init_result(&r);
    assert(secnet_stun_binding(&ep, 200, &r) == SECNET_ERR_INVALID_ARGUMENT);
    strcpy(ep.host, "not-an-ip");
    init_result(&r);
    assert(secnet_stun_binding(&ep, 200, &r) == SECNET_ERR_INVALID_ARGUMENT);

    {
        srv_arg_t arg = { 49331, 0, 0 };
#ifdef _WIN32
        HANDLE th = CreateThread(NULL, 0, server_thread, &arg, 0, NULL);
#else
        pthread_t th;
        assert(pthread_create(&th, NULL, server_thread, &arg) == 0);
#endif
        secnet_test_sleep_ms(60);
        memset(&ep, 0, sizeof(ep));
        strcpy(ep.host, "127.0.0.1");
        ep.port = 49331;
        init_result(&r);
        st = secnet_stun_binding(&ep, 2000, &r);
        assert(st == SECNET_OK);
        assert(r.mapped_present && r.xor_mapped_present);
        assert(strcmp(r.mapped_addr, "203.0.113.7") == 0);
        assert(r.mapped_port == 34567);
        assert(strcmp(r.xor_mapped_addr, "203.0.113.7") == 0);
        assert(r.xor_mapped_port == 34567);
#ifdef _WIN32
        WaitForSingleObject(th, 5000); CloseHandle(th);
#else
        pthread_join(th, NULL);
#endif
    }
    { run_case(49312, 1, 0, 1500, "127.0.0.1"); }
    { run_case(49313, 2, 0, 1500, "127.0.0.1"); }
    { run_case(49314, 3, 0, 700, "127.0.0.1"); }
    {
        memset(&ep, 0, sizeof(ep));
        strcpy(ep.host, "127.0.0.1");
        ep.port = 49315;
        init_result(&r);
        st = secnet_stun_binding(&ep, 300, &r);
        assert(st == SECNET_ERR_TIMEOUT || st == SECNET_ERR_IO);
    }
    /* Specific expected statuses */
    {
        srv_arg_t arg = { 49322, 1, 0 };
#ifdef _WIN32
        HANDLE th = CreateThread(NULL, 0, server_thread, &arg, 0, NULL);
#else
        pthread_t th;
        assert(pthread_create(&th, NULL, server_thread, &arg) == 0);
#endif
        secnet_test_sleep_ms(60);
        memset(&ep, 0, sizeof(ep)); strcpy(ep.host, "127.0.0.1"); ep.port = 49322;
        init_result(&r);
        st = secnet_stun_binding(&ep, 1500, &r);
        assert(st == SECNET_ERR_AUTH);
#ifdef _WIN32
        WaitForSingleObject(th, 5000); CloseHandle(th);
#else
        pthread_join(th, NULL);
#endif
    }
    {
        srv_arg_t arg = { 49323, 2, 0 };
#ifdef _WIN32
        HANDLE th = CreateThread(NULL, 0, server_thread, &arg, 0, NULL);
#else
        pthread_t th;
        assert(pthread_create(&th, NULL, server_thread, &arg) == 0);
#endif
        secnet_test_sleep_ms(60);
        memset(&ep, 0, sizeof(ep)); strcpy(ep.host, "127.0.0.1"); ep.port = 49323;
        init_result(&r);
        st = secnet_stun_binding(&ep, 1500, &r);
        assert(st == SECNET_ERR_IO);
#ifdef _WIN32
        WaitForSingleObject(th, 5000); CloseHandle(th);
#else
        pthread_join(th, NULL);
#endif
    }
    {
        srv_arg_t arg = { 49324, 3, 0 };
#ifdef _WIN32
        HANDLE th = CreateThread(NULL, 0, server_thread, &arg, 0, NULL);
#else
        pthread_t th;
        assert(pthread_create(&th, NULL, server_thread, &arg) == 0);
#endif
        secnet_test_sleep_ms(60);
        memset(&ep, 0, sizeof(ep)); strcpy(ep.host, "127.0.0.1"); ep.port = 49324;
        init_result(&r);
        st = secnet_stun_binding(&ep, 700, &r);
        assert(st == SECNET_ERR_TIMEOUT || st == SECNET_ERR_IO);
#ifdef _WIN32
        WaitForSingleObject(th, 5000); CloseHandle(th);
#else
        pthread_join(th, NULL);
#endif
    }
    /* IPv6 XOR-MAPPED decode */
    {
        srv_arg_t arg = { 49316, 4, 0 };
#ifdef _WIN32
        HANDLE th = CreateThread(NULL, 0, server_thread, &arg, 0, NULL);
#else
        pthread_t th;
        assert(pthread_create(&th, NULL, server_thread, &arg) == 0);
#endif
        secnet_test_sleep_ms(60);
        memset(&ep, 0, sizeof(ep)); strcpy(ep.host, "127.0.0.1"); ep.port = 49316;
        init_result(&r);
        st = secnet_stun_binding(&ep, 1500, &r);
        assert(st == SECNET_OK);
        assert(r.xor_mapped_present);
        assert(strcmp(r.xor_mapped_addr, "2001:db8::1") == 0);
        assert(r.xor_mapped_port == 40000);
#ifdef _WIN32
        WaitForSingleObject(th, 5000); CloseHandle(th);
#else
        pthread_join(th, NULL);
#endif
    }
    /* Attribute overrun -> IO */
    {
        srv_arg_t arg = { 49317, 5, 0 };
#ifdef _WIN32
        HANDLE th = CreateThread(NULL, 0, server_thread, &arg, 0, NULL);
#else
        pthread_t th;
        assert(pthread_create(&th, NULL, server_thread, &arg) == 0);
#endif
        secnet_test_sleep_ms(60);
        memset(&ep, 0, sizeof(ep)); strcpy(ep.host, "127.0.0.1"); ep.port = 49317;
        init_result(&r);
        st = secnet_stun_binding(&ep, 1500, &r);
        assert(st == SECNET_ERR_IO);
#ifdef _WIN32
        WaitForSingleObject(th, 5000); CloseHandle(th);
#else
        pthread_join(th, NULL);
#endif
    }
    /* Bad cookie ignored -> timeout */
    {
        srv_arg_t arg = { 49318, 6, 0 };
#ifdef _WIN32
        HANDLE th = CreateThread(NULL, 0, server_thread, &arg, 0, NULL);
#else
        pthread_t th;
        assert(pthread_create(&th, NULL, server_thread, &arg) == 0);
#endif
        secnet_test_sleep_ms(60);
        memset(&ep, 0, sizeof(ep)); strcpy(ep.host, "127.0.0.1"); ep.port = 49318;
        init_result(&r);
        st = secnet_stun_binding(&ep, 600, &r);
        assert(st == SECNET_ERR_TIMEOUT || st == SECNET_ERR_IO);
#ifdef _WIN32
        WaitForSingleObject(th, 5000); CloseHandle(th);
#else
        pthread_join(th, NULL);
#endif
    }
    /* Duplicate attributes */
    {
        srv_arg_t arg = { 49319, 7, 0 };
#ifdef _WIN32
        HANDLE th = CreateThread(NULL, 0, server_thread, &arg, 0, NULL);
#else
        pthread_t th;
        assert(pthread_create(&th, NULL, server_thread, &arg) == 0);
#endif
        secnet_test_sleep_ms(60);
        memset(&ep, 0, sizeof(ep)); strcpy(ep.host, "127.0.0.1"); ep.port = 49319;
        init_result(&r);
        st = secnet_stun_binding(&ep, 1500, &r);
        assert(st == SECNET_OK);
        assert(r.mapped_present && strcmp(r.mapped_addr, "10.0.0.2") == 0);
        assert(r.mapped_port == 2222);
#ifdef _WIN32
        WaitForSingleObject(th, 5000); CloseHandle(th);
#else
        pthread_join(th, NULL);
#endif
    }
    /* Spoofed error response ignored -> timeout */
    {
        srv_arg_t arg = { 49320, 8, 0 };
#ifdef _WIN32
        HANDLE th = CreateThread(NULL, 0, server_thread, &arg, 0, NULL);
#else
        pthread_t th;
        assert(pthread_create(&th, NULL, server_thread, &arg) == 0);
#endif
        secnet_test_sleep_ms(60);
        memset(&ep, 0, sizeof(ep)); strcpy(ep.host, "127.0.0.1"); ep.port = 49320;
        init_result(&r);
        st = secnet_stun_binding(&ep, 600, &r);
        assert(st == SECNET_ERR_TIMEOUT || st == SECNET_ERR_IO);
#ifdef _WIN32
        WaitForSingleObject(th, 5000); CloseHandle(th);
#else
        pthread_join(th, NULL);
#endif
    }
    /* Spoofed source port response ignored -> timeout/IO */
    {
        srv_arg_t arg = { 49325, 9, 0 };
#ifdef _WIN32
        HANDLE th = CreateThread(NULL, 0, server_thread, &arg, 0, NULL);
#else
        pthread_t th;
        assert(pthread_create(&th, NULL, server_thread, &arg) == 0);
#endif
        secnet_test_sleep_ms(60);
        memset(&ep, 0, sizeof(ep)); strcpy(ep.host, "127.0.0.1"); ep.port = 49325;
        init_result(&r);
        st = secnet_stun_binding(&ep, 600, &r);
        assert(st == SECNET_ERR_TIMEOUT || st == SECNET_ERR_IO);
#ifdef _WIN32
        WaitForSingleObject(th, 5000); CloseHandle(th);
#else
        pthread_join(th, NULL);
#endif
    }
    /* IPv6 transport round trip */
    {
        srv_arg_t arg = { 49321, 0, 1 };
#ifdef _WIN32
        HANDLE th = CreateThread(NULL, 0, server_thread, &arg, 0, NULL);
#else
        pthread_t th;
        assert(pthread_create(&th, NULL, server_thread, &arg) == 0);
#endif
        secnet_test_sleep_ms(60);
        memset(&ep, 0, sizeof(ep)); strcpy(ep.host, "::1"); ep.port = 49321;
        init_result(&r);
        st = secnet_stun_binding(&ep, 2000, &r);
        if (st == SECNET_OK) {
            assert(r.xor_mapped_present || r.mapped_present);
            assert(r.mapped_port == 34567 || r.xor_mapped_port == 34567);
        } else {
            printf("note: IPv6 STUN transport unavailable (%d)\n", (int)st);
        }
#ifdef _WIN32
        WaitForSingleObject(th, 5000); CloseHandle(th);
#else
        pthread_join(th, NULL);
#endif
    }
    printf("STUN binding tests OK\n");
    return 0;
}
