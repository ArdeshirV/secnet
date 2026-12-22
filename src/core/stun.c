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
    uint32_t length;
    size_t off;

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
        /* Validate response header and transaction id. */
        if (n < STUN_HEADER_SIZE) {
            continue;
        }
        if (stun_rd32(resp + 4) != STUN_MAGIC_COOKIE ||
            memcmp(resp + 8, out_result->transaction_id, 12) != 0) {
            continue; /* not our response (cookie/transaction mismatch) */
        }
        if (stun_rd16(resp) == STUN_BINDING_ERROR) {
            secnet_sock_close(sock);
            return SECNET_ERR_AUTH;
        }
        if (stun_rd16(resp) != STUN_BINDING_SUCCESS) {
            continue; /* unrelated message type */
        }
        length = stun_rd16(resp + 2);
        if (length % 4 != 0 || (size_t)length + STUN_HEADER_SIZE > n) {
            secnet_sock_close(sock);
            return SECNET_ERR_IO;
        }
        off = STUN_HEADER_SIZE;
        while (off + 4 <= STUN_HEADER_SIZE + (size_t)length) {
            uint16_t atype = stun_rd16(resp + off);
            uint16_t alen = stun_rd16(resp + off + 2);
            size_t padded = (size_t)((alen + 3u) & ~3u);
            const uint8_t *val = resp + off + 4;
            if (off + 4 + (size_t)alen > STUN_HEADER_SIZE + (size_t)length ||
                off + 4 + padded > STUN_HEADER_SIZE + (size_t)length) {
                secnet_sock_close(sock);
                return SECNET_ERR_IO;
            }
            if (atype == STUN_ATTR_MAPPED_ADDRESS &&
                stun_decode_addr(val, alen, 0, out_result->transaction_id,
                                 out_result->mapped_addr,
                                 sizeof(out_result->mapped_addr),
                                 &out_result->mapped_port) == 0) {
                out_result->mapped_present = 1;
            } else if (atype == STUN_ATTR_XOR_MAPPED_ADDRESS &&
                       stun_decode_addr(val, alen, 1, out_result->transaction_id,
                                        out_result->xor_mapped_addr,
                                        sizeof(out_result->xor_mapped_addr),
                                        &out_result->xor_mapped_port) == 0) {
                out_result->xor_mapped_present = 1;
            } else if (atype == STUN_ATTR_OTHER_ADDRESS &&
                       stun_decode_addr(val, alen, 0, out_result->transaction_id,
                                        out_result->other_addr,
                                        sizeof(out_result->other_addr),
                                        &out_result->other_port) == 0) {
                out_result->other_present = 1;
            }
            off += 4 + padded;
        }
        secnet_sock_close(sock);
        if (!out_result->mapped_present && !out_result->xor_mapped_present) {
            return SECNET_ERR_IO;
        }
        return SECNET_OK;
    }
}
