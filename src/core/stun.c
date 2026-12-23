#include "internal/secnet_internal.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#ifndef _WIN32
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#else
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#endif

#define STUN_HEADER_SIZE 20
#define STUN_MAGIC_COOKIE 0x2112A442u
#define STUN_BINDING_REQUEST 0x0001u
#define STUN_BINDING_SUCCESS 0x0101u
#define STUN_BINDING_ERROR 0x0111u
#define STUN_ATTR_MAPPED_ADDRESS 0x0001u
#define STUN_ATTR_XOR_MAPPED_ADDRESS 0x0020u
#define STUN_ATTR_OTHER_ADDRESS 0x802Cu

static int stun_random(uint8_t *out, size_t len) {
#ifdef _WIN32
    return BCryptGenRandom(NULL, out, (ULONG)len,
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 ? 0 : -1;
#else
    FILE *f = fopen("/dev/urandom", "rb");
    size_t got;
    if (f == NULL) {
        return -1;
    }
    got = fread(out, 1, len, f);
    fclose(f);
    return got == len ? 0 : -1;
#endif
}

static uint16_t stun_rd16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t stun_rd32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void stun_wr16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void stun_wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static int stun_is_v6_literal(const char *host) {
    return host != NULL && strchr(host, ':') != NULL;
}

/* Compares a received source address text with the queried server address.
 * Strips any %zone suffix from IPv6 literals before comparison. */
static int stun_same_addr(const char *a, const char *b, int is_v6) {
    char ip_a[64], ip_b[64];
    uint8_t bin_a[16], bin_b[16];

    if (a == NULL || b == NULL) {
        return 0;
    }
    if (strlen(a) >= sizeof(ip_a) || strlen(b) >= sizeof(ip_b)) {
        return 0;
    }
    memcpy(ip_a, a, strlen(a) + 1);
    memcpy(ip_b, b, strlen(b) + 1);
    if (is_v6) {
        char *pct;
        pct = strchr(ip_a, '%');
        if (pct != NULL) {
            *pct = '\0';
        }
        pct = strchr(ip_b, '%');
        if (pct != NULL) {
            *pct = '\0';
        }
        if (inet_pton(AF_INET6, ip_a, bin_a) != 1 ||
            inet_pton(AF_INET6, ip_b, bin_b) != 1) {
            return 0;
        }
        return memcmp(bin_a, bin_b, 16) == 0;
    }
    if (inet_pton(AF_INET, ip_a, bin_a) != 1 ||
        inet_pton(AF_INET, ip_b, bin_b) != 1) {
        return 0;
    }
    return memcmp(bin_a, bin_b, 4) == 0;
}

/* Decodes a STUN address attribute (family 1=IPv4, 2=IPv6) into text+port.
 * If xor_cookie is non-NULL, applies RFC 5389 XOR decoding using cookie and
 * the 12-byte transaction id. */
static int stun_decode_addr(const uint8_t *val, size_t len, int is_xor,
                            const uint8_t *txid, char *out_ip, size_t ip_cap,
                            uint16_t *out_port) {
    uint8_t family;
    uint16_t port;
    uint8_t addr[16];
    char text[64];

    if (len < 4) {
        return -1;
    }
    family = val[1];
    port = stun_rd16(val + 2);
    if (is_xor) {
        port ^= (uint16_t)(STUN_MAGIC_COOKIE >> 16);
    }
    if (family == 0x01) {
        if (len < 8) {
            return -1;
        }
        memcpy(addr, val + 4, 4);
        if (is_xor) {
            uint8_t cookie[4];
            stun_wr32(cookie, STUN_MAGIC_COOKIE);
            for (int i = 0; i < 4; i++) {
                addr[i] ^= cookie[i];
            }
        }
        if (inet_ntop(AF_INET, addr, text, sizeof(text)) == NULL) {
            return -1;
        }
    } else if (family == 0x02) {
        if (len < 20) {
            return -1;
        }
        memcpy(addr, val + 4, 16);
        if (is_xor) {
            uint8_t mask[16];
            stun_wr32(mask, STUN_MAGIC_COOKIE);
            memcpy(mask + 4, txid, 12);
            for (int i = 0; i < 16; i++) {
                addr[i] ^= mask[i];
            }
        }
        if (inet_ntop(AF_INET6, addr, text, sizeof(text)) == NULL) {
            return -1;
        }
    } else {
        return -1;
    }
    if (strlen(text) + 1 > ip_cap) {
        return -1;
    }
    memcpy(out_ip, text, strlen(text) + 1);
    if (out_port != NULL) {
        *out_port = port;
    }
    return 0;
}

int secnet_stun_parse_response(const uint8_t *msg, size_t n,
                               const uint8_t expected_txid[12],
                               secnet_stun_result_t *out) {
    uint32_t length;
    size_t off;

    if (msg == NULL || out == NULL || n < STUN_HEADER_SIZE) {
        return 0;
    }
    if (stun_rd32(msg + 4) != STUN_MAGIC_COOKIE ||
        (expected_txid != NULL &&
         memcmp(msg + 8, expected_txid, 12) != 0)) {
        return 0; /* not our response */
    }
    if (stun_rd16(msg) == STUN_BINDING_ERROR) {
        return -2;
    }
    if (stun_rd16(msg) != STUN_BINDING_SUCCESS) {
        return 0; /* unrelated message type */
    }
    length = stun_rd16(msg + 2);
    if (length % 4 != 0 || (size_t)length + STUN_HEADER_SIZE > n) {
        return -1;
    }
    if (expected_txid != NULL) {
        memcpy(out->transaction_id, expected_txid, 12);
    } else {
        memcpy(out->transaction_id, msg + 8, 12);
    }
    memset(out->mapped_addr, 0, sizeof(out->mapped_addr));
    memset(out->xor_mapped_addr, 0, sizeof(out->xor_mapped_addr));
    memset(out->other_addr, 0, sizeof(out->other_addr));
    out->mapped_present = 0;
    out->xor_mapped_present = 0;
    out->other_present = 0;
    out->mapped_port = 0;
    out->xor_mapped_port = 0;
    out->other_port = 0;
    off = STUN_HEADER_SIZE;
    while (off + 4 <= STUN_HEADER_SIZE + (size_t)length) {
        uint16_t atype = stun_rd16(msg + off);
        uint16_t alen = stun_rd16(msg + off + 2);
        size_t padded = (size_t)((alen + 3u) & ~3u);
        const uint8_t *val = msg + off + 4;
        if (off + 4 + (size_t)alen > STUN_HEADER_SIZE + (size_t)length ||
            off + 4 + padded > STUN_HEADER_SIZE + (size_t)length) {
            return -1;
        }
        if (atype == STUN_ATTR_MAPPED_ADDRESS &&
            stun_decode_addr(val, alen, 0, msg + 8, out->mapped_addr,
                             sizeof(out->mapped_addr), &out->mapped_port) == 0) {
            out->mapped_present = 1;
        } else if (atype == STUN_ATTR_XOR_MAPPED_ADDRESS &&
                   stun_decode_addr(val, alen, 1, msg + 8, out->xor_mapped_addr,
                                    sizeof(out->xor_mapped_addr),
                                    &out->xor_mapped_port) == 0) {
            out->xor_mapped_present = 1;
        } else if (atype == STUN_ATTR_OTHER_ADDRESS &&
                   stun_decode_addr(val, alen, 0, msg + 8, out->other_addr,
                                    sizeof(out->other_addr), &out->other_port) == 0) {
            out->other_present = 1;
        }
        off += 4 + padded;
    }
    if (!out->mapped_present && !out->xor_mapped_present) {
        return -1;
    }
    return 1;
}

secnet_status_t secnet_stun_binding(const secnet_endpoint_t *server,
                                    uint32_t timeout_ms,
                                    secnet_stun_result_t *out_result) {
    secnet_socket_t sock = SECNET_INVALID_SOCKET;
    int is_v6;
    uint8_t req[STUN_HEADER_SIZE];
    uint8_t resp[576];
    uint64_t deadline;
    uint32_t rto = 500;
    size_t n = 0;
    secnet_status_t st;
    char from_ip[64];
    uint16_t from_port = 0;

    if (server == NULL || out_result == NULL ||
        server->host[0] == '\0' || server->port == 0 ||
        out_result->struct_size != sizeof(*out_result) ||
        out_result->abi_version != SECNET_ABI_VERSION) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (timeout_ms == 0) {
        timeout_ms = 3000;
    }
    memset(out_result->mapped_addr, 0, sizeof(out_result->mapped_addr));
    memset(out_result->xor_mapped_addr, 0, sizeof(out_result->xor_mapped_addr));
    memset(out_result->other_addr, 0, sizeof(out_result->other_addr));
    out_result->mapped_present = 0;
    out_result->xor_mapped_present = 0;
    out_result->other_present = 0;
    out_result->mapped_port = 0;
    out_result->xor_mapped_port = 0;
    out_result->other_port = 0;
    if (stun_random(out_result->transaction_id, 12) != 0) {
        return SECNET_ERR_INTERNAL;
    }
    is_v6 = stun_is_v6_literal(server->host);
    {
        char lit[64];
        uint8_t bin[16];
        if (strlen(server->host) >= sizeof(lit)) {
            return SECNET_ERR_INVALID_ARGUMENT;
        }
        memcpy(lit, server->host, strlen(server->host) + 1);
        if (is_v6) {
            char *pct = strchr(lit, '%');
            if (pct != NULL) {
                *pct = '\0';
            }
            if (inet_pton(AF_INET6, lit, bin) != 1) {
                return SECNET_ERR_INVALID_ARGUMENT;
            }
        } else if (inet_pton(AF_INET, lit, bin) != 1) {
            return SECNET_ERR_INVALID_ARGUMENT; /* hostnames not resolved */
        }
    }
    if (is_v6) {
        st = secnet_sock_udp6_open(0, &sock);
    } else {
        st = secnet_sock_udp_open(0, &sock);
    }
    if (st != SECNET_OK) {
        return st;
    }
    stun_wr16(req, STUN_BINDING_REQUEST);
    stun_wr16(req + 2, 0);
    stun_wr32(req + 4, STUN_MAGIC_COOKIE);
    memcpy(req + 8, out_result->transaction_id, 12);

    deadline = secnet_now_ms() + timeout_ms;
    for (;;) {
        uint32_t remaining;
        uint32_t wait_ms;
        uint64_t now = secnet_now_ms();
        uint32_t this_rto;
        if (now >= deadline) {
            secnet_sock_close(sock);
            return SECNET_ERR_TIMEOUT;
        }
        remaining = (uint32_t)(deadline - now);
        this_rto = rto < remaining ? rto : remaining;
        if (is_v6) {
            st = secnet_sock_udp6_send(sock, server->host, server->port, req,
                                       sizeof(req));
        } else {
            st = secnet_sock_udp_send(sock, server->host, server->port, req,
                                      sizeof(req));
        }
        if (st != SECNET_OK) {
            secnet_sock_close(sock);
            return st;
        }
        wait_ms = this_rto;
        if (now + wait_ms > deadline) {
            wait_ms = (uint32_t)(deadline - now);
        }
        if (is_v6) {
            st = secnet_sock_udp6_recv(sock, resp, sizeof(resp), wait_ms,
                                       from_ip, sizeof(from_ip), &from_port, &n);
        } else {
            st = secnet_sock_udp_recv(sock, resp, sizeof(resp), wait_ms,
                                      from_ip, sizeof(from_ip), &from_port, &n);
        }
        if (st != SECNET_OK) {
            if (st == SECNET_ERR_TIMEOUT) {
                rto *= 2;
                if (rto > 4000) {
                    rto = 4000;
                }
                continue;
            }
            secnet_sock_close(sock);
            return st;
        }
        /* RFC 5389 section 7.3.1: ignore responses that do not come from the
         * server's IP address and port. */
        if (from_port != server->port ||
            !stun_same_addr(from_ip, server->host, is_v6)) {
            continue;
        }
        {
            int pr = secnet_stun_parse_response(resp, n,
                                                out_result->transaction_id,
                                                out_result);
            if (pr == 0) {
                continue; /* foreign/unrelated response */
            }
            if (pr == -2) {
                secnet_sock_close(sock);
                return SECNET_ERR_AUTH;
            }
            if (pr < 0) {
                secnet_sock_close(sock);
                return SECNET_ERR_IO;
            }
            secnet_sock_close(sock);
            return SECNET_OK;
        }
    }
}

