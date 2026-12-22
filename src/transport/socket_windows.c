#include "internal/secnet_socket.h"

#ifdef _WIN32

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_wsa_started = 0;

int secnet_net_init(void) {
    WSADATA wsa;
    if (!g_wsa_started) {
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            return -1;
        }
        g_wsa_started = 1;
    }
    return 0;
}

void secnet_net_cleanup(void) {
    if (g_wsa_started) {
        WSACleanup();
        g_wsa_started = 0;
    }
}

static secnet_status_t set_nonblocking(secnet_socket_t sock, int enable) {
    u_long mode = enable ? 1UL : 0UL;
    return ioctlsocket(sock, FIONBIO, &mode) == 0 ? SECNET_OK : SECNET_ERR_IO;
}

static int wait_sock(secnet_socket_t sock, int writable, uint32_t timeout_ms, int *so_err) {
    fd_set set;
    struct timeval tv;
    int rc;

    FD_ZERO(&set);
    FD_SET(sock, &set);
    tv.tv_sec = (long)(timeout_ms / 1000u);
    tv.tv_usec = (long)((timeout_ms % 1000u) * 1000u);
    rc = select(0, writable ? NULL : &set, writable ? &set : NULL, NULL, &tv);
    if (so_err != NULL) {
        int err_len = sizeof(*so_err);
        *so_err = 0;
        if (rc > 0) {
            getsockopt(sock, SOL_SOCKET, SO_ERROR, (char *)so_err, &err_len);
        }
    }
    return rc;
}

secnet_status_t secnet_sock_listen(const char *host, uint16_t port,
                                   uint32_t backlog, secnet_socket_t *out) {
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    char port_str[16];
    secnet_socket_t sock = SECNET_INVALID_SOCKET;
    BOOL one = TRUE;

    if (host == NULL || out == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    (void)snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);
    if (getaddrinfo(host[0] != '\0' ? host : NULL, port_str, &hints, &res) != 0) {
        return SECNET_ERR_NOT_FOUND;
    }
    sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (sock == SECNET_INVALID_SOCKET) {
        freeaddrinfo(res);
        return SECNET_ERR_IO;
    }
    setsockopt(sock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof(one));
    if (bind(sock, res->ai_addr, (int)res->ai_addrlen) != 0 ||
        listen(sock, backlog > 0 ? (int)backlog : 16) != 0) {
        freeaddrinfo(res);
        secnet_sock_close(sock);
        return SECNET_ERR_IO;
    }
    freeaddrinfo(res);
    if (set_nonblocking(sock, 1) != SECNET_OK) {
        secnet_sock_close(sock);
        return SECNET_ERR_IO;
    }
    *out = sock;
    return SECNET_OK;
}

secnet_status_t secnet_sock_accept(secnet_socket_t listener, uint32_t timeout_ms,
                                   secnet_socket_t *out) {
    int rc;
    secnet_socket_t sock;

    if (out == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    rc = wait_sock(listener, 0, timeout_ms, NULL);
    if (rc == 0) {
        return SECNET_ERR_TIMEOUT;
    }
    if (rc < 0) {
        return SECNET_ERR_IO;
    }
    sock = accept(listener, NULL, NULL);
    if (sock == SECNET_INVALID_SOCKET) {
        return SECNET_ERR_IO;
    }
    if (set_nonblocking(sock, 1) != SECNET_OK) {
        secnet_sock_close(sock);
        return SECNET_ERR_IO;
    }
    *out = sock;
    return SECNET_OK;
}

secnet_status_t secnet_sock_connect(const char *host, uint16_t port,
                                    uint32_t timeout_ms, secnet_socket_t *out) {
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    char port_str[16];
    secnet_status_t status = SECNET_ERR_IO;

    if (host == NULL || host[0] == '\0' || out == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    (void)snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);
    if (getaddrinfo(host, port_str, &hints, &res) != 0) {
        return SECNET_ERR_NOT_FOUND;
    }
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        secnet_socket_t sock = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        int rc;
        int so_err = 0;
        if (sock == SECNET_INVALID_SOCKET) {
            continue;
        }
        if (set_nonblocking(sock, 1) != SECNET_OK) {
            secnet_sock_close(sock);
            continue;
        }
        if (connect(sock, ai->ai_addr, (int)ai->ai_addrlen) == 0) {
            *out = sock;
            status = SECNET_OK;
            break;
        }
        if (WSAGetLastError() == WSAEWOULDBLOCK) {
            rc = wait_sock(sock, 1, timeout_ms, &so_err);
            if (rc > 0 && so_err == 0) {
                *out = sock;
                status = SECNET_OK;
                break;
            }
            if (rc == 0) {
                status = SECNET_ERR_TIMEOUT;
            }
        }
        secnet_sock_close(sock);
        if (status == SECNET_ERR_TIMEOUT) {
            break;
        }
    }
    freeaddrinfo(res);
    return status;
}

secnet_status_t secnet_sock_wait(secnet_socket_t sock, int want_write, uint32_t timeout_ms) {
    int rc = wait_sock(sock, want_write, timeout_ms, NULL);
    if (rc == 0) {
        return SECNET_ERR_AGAIN;
    }
    if (rc < 0) {
        return SECNET_ERR_IO;
    }
    return SECNET_OK;
}

int secnet_sock_wait_any(const secnet_socket_t *socks, const int *want_write,
                         size_t count, uint32_t timeout_ms) {
    WSAPOLLFD *pfds;
    size_t i;
    int rc;

    if (count == 0 || socks == NULL || want_write == NULL) {
        return 0;
    }
    if (count > 4096) {
        count = 4096;
    }
    pfds = (WSAPOLLFD *)calloc(count, sizeof(*pfds));
    if (pfds == NULL) {
        return -1;
    }
    for (i = 0; i < count; i++) {
        pfds[i].fd = socks[i];
        pfds[i].events = want_write[i] ? POLLWRNORM : POLLRDNORM;
        pfds[i].revents = 0;
    }
    do {
        rc = WSAPoll(pfds, (ULONG)count, timeout_ms > 0x7fffffffu ? 0x7fffffff : (int)timeout_ms);
    } while (rc < 0 && WSAGetLastError() == WSAEINTR);
    if (rc <= 0) {
        free(pfds);
        return rc;
    }
    for (i = 0; i < count; i++) {
        if (pfds[i].revents != 0) {
            free(pfds);
            return (int)i + 1;
        }
    }
    free(pfds);
    return 0;
}

secnet_status_t secnet_sock_send_try(secnet_socket_t sock, const void *data,
                                     size_t len, size_t *out_sent) {
    const char *ptr = (const char *)data;
    size_t sent = 0;
    if (data == NULL || out_sent == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (len > 0x7fffffffu) {
        return SECNET_ERR_LIMIT;
    }
    while (sent < len) {
        int n = send(sock, ptr + sent, (int)(len - sent), 0);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        *out_sent = sent;
        if (n < 0 && WSAGetLastError() == WSAEWOULDBLOCK) {
            return sent > 0 ? SECNET_OK : SECNET_ERR_AGAIN;
        }
        return SECNET_ERR_IO;
    }
    *out_sent = sent;
    return SECNET_OK;
}

secnet_status_t secnet_sock_recv_try(secnet_socket_t sock, void *buf, size_t cap,
                                     size_t *out_received) {
    int n;
    if (buf == NULL || out_received == NULL || cap == 0) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (cap > 0x7fffffffu) {
        cap = 0x7fffffffu;
    }
    n = recv(sock, (char *)buf, (int)cap, 0);
    if (n > 0) {
        *out_received = (size_t)n;
        return SECNET_OK;
    }
    *out_received = 0;
    if (n < 0 && WSAGetLastError() == WSAEWOULDBLOCK) {
        return SECNET_ERR_AGAIN;
    }
    return SECNET_ERR_IO;
}

secnet_status_t secnet_sock_send(secnet_socket_t sock, const void *data,
                                 size_t len, uint32_t timeout_ms,
                                 size_t *out_sent) {
    const char *ptr = (const char *)data;
    size_t sent = 0;

    if (data == NULL || out_sent == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (len > 0x7fffffffu) {
        return SECNET_ERR_LIMIT;
    }
    while (sent < len) {
        int n = send(sock, ptr + sent, (int)(len - sent), 0);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        if (n < 0 && WSAGetLastError() == WSAEWOULDBLOCK) {
            int rc = wait_sock(sock, 1, timeout_ms, NULL);
            if (rc == 0) {
                *out_sent = sent;
                return SECNET_ERR_TIMEOUT;
            }
            if (rc < 0) {
                *out_sent = sent;
                return SECNET_ERR_IO;
            }
            continue;
        }
        *out_sent = sent;
        return SECNET_ERR_IO;
    }
    *out_sent = sent;
    return SECNET_OK;
}

secnet_status_t secnet_sock_recv(secnet_socket_t sock, void *buf, size_t cap,
                                 uint32_t timeout_ms, size_t *out_received) {
    if (buf == NULL || out_received == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (cap == 0) {
        *out_received = 0;
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (cap > 0x7fffffffu) {
        cap = 0x7fffffffu;
    }
    for (;;) {
        int n = recv(sock, (char *)buf, (int)cap, 0);
        if (n > 0) {
            *out_received = (size_t)n;
            return SECNET_OK;
        }
        if (n == 0) {
            *out_received = 0;
            return SECNET_ERR_IO;
        }
        if (WSAGetLastError() == WSAEWOULDBLOCK) {
            int rc = wait_sock(sock, 0, timeout_ms, NULL);
            if (rc == 0) {
                *out_received = 0;
                return SECNET_ERR_TIMEOUT;
            }
            if (rc < 0) {
                *out_received = 0;
                return SECNET_ERR_IO;
            }
            continue;
        }
        *out_received = 0;
        return SECNET_ERR_IO;
    }
}


secnet_status_t secnet_sock_udp_open(uint16_t port, secnet_socket_t *out) {
    struct sockaddr_in addr;
    secnet_socket_t sock = SECNET_INVALID_SOCKET;
    BOOL one = TRUE;

    if (out == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == SECNET_INVALID_SOCKET) {
        return SECNET_ERR_IO;
    }
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
    setsockopt(sock, SOL_SOCKET, SO_BROADCAST, (const char *)&one, sizeof(one));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);
    if (bind(sock, (struct sockaddr *)&addr, (int)sizeof(addr)) != 0) {
        secnet_sock_close(sock);
        return SECNET_ERR_IO;
    }
    if (set_nonblocking(sock, 1) != SECNET_OK) {
        secnet_sock_close(sock);
        return SECNET_ERR_IO;
    }
    *out = sock;
    return SECNET_OK;
}

secnet_status_t secnet_sock_udp_send(secnet_socket_t sock, const char *host,
                                     uint16_t port, const void *data, size_t len) {
    struct sockaddr_in addr;
    struct in_addr in;

    if (host == NULL || data == NULL || len == 0 || len > 0x7fffffffu) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, host, &in) != 1) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    addr.sin_addr = in;
    if (sendto(sock, (const char *)data, (int)len, 0,
               (struct sockaddr *)&addr, (int)sizeof(addr)) == SOCKET_ERROR) {
        return SECNET_ERR_IO;
    }
    return SECNET_OK;
}

secnet_status_t secnet_sock_udp_recv(secnet_socket_t sock, void *buf, size_t cap,
                                     uint32_t timeout_ms, char *out_ip,
                                     size_t out_ip_cap, uint16_t *out_port,
                                     size_t *out_len) {
    struct sockaddr_in from;
    int from_len = (int)sizeof(from);
    int n;

    if (buf == NULL || out_len == NULL || cap == 0) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (cap > 0x7fffffffu) {
        cap = 0x7fffffffu;
    }
    for (;;) {
        from_len = (int)sizeof(from);
        n = recvfrom(sock, (char *)buf, (int)cap, 0,
                     (struct sockaddr *)&from, &from_len);
        if (n > 0) {
            if (out_ip != NULL && out_ip_cap > 0) {
                if (inet_ntop(AF_INET, &from.sin_addr, out_ip, (DWORD)out_ip_cap) == NULL) {
                    out_ip[0] = '\0';
                }
            }
            if (out_port != NULL) {
                *out_port = ntohs(from.sin_port);
            }
            *out_len = (size_t)n;
            return SECNET_OK;
        }
        if (n < 0 && WSAGetLastError() == WSAEWOULDBLOCK) {
            int rc = wait_sock(sock, 0, timeout_ms, NULL);
            if (rc == 0) {
                *out_len = 0;
                return SECNET_ERR_TIMEOUT;
            }
            if (rc < 0) {
                *out_len = 0;
                return SECNET_ERR_IO;
            }
            continue;
        }
        *out_len = 0;
        return SECNET_ERR_IO;
    }
}


secnet_status_t secnet_sock_udp6_open(uint16_t port, secnet_socket_t *out) {
    struct sockaddr_in6 addr;
    secnet_socket_t sock = SECNET_INVALID_SOCKET;
    BOOL one = TRUE;

    if (out == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    sock = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == SECNET_INVALID_SOCKET) {
        return SECNET_ERR_IO;
    }
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
    setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&one, sizeof(one));
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_addr = in6addr_any;
    addr.sin6_port = htons(port);
    if (bind(sock, (struct sockaddr *)&addr, (int)sizeof(addr)) != 0) {
        secnet_sock_close(sock);
        return SECNET_ERR_IO;
    }
    if (set_nonblocking(sock, 1) != SECNET_OK) {
        secnet_sock_close(sock);
        return SECNET_ERR_IO;
    }
    *out = sock;
    return SECNET_OK;
}

secnet_status_t secnet_sock_udp6_send(secnet_socket_t sock, const char *host,
                                      uint16_t port, const void *data, size_t len) {
    struct sockaddr_in6 addr;
    struct in6_addr in6;

    if (host == NULL || data == NULL || len == 0 || len > 0x7fffffffu) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_port = htons(port);
    if (inet_pton(AF_INET6, host, &in6) != 1) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    addr.sin6_addr = in6;
    if (IN6_IS_ADDR_LINKLOCAL(&in6) || IN6_IS_ADDR_MULTICAST(&in6)) {
        addr.sin6_scope_id = 1;
    }
    if (sendto(sock, (const char *)data, (int)len, 0,
               (struct sockaddr *)&addr, (int)sizeof(addr)) == SOCKET_ERROR) {
        return SECNET_ERR_IO;
    }
    return SECNET_OK;
}

secnet_status_t secnet_sock_udp6_recv(secnet_socket_t sock, void *buf, size_t cap,
                                      uint32_t timeout_ms, char *out_ip,
                                      size_t out_ip_cap, uint16_t *out_port,
                                      size_t *out_len) {
    struct sockaddr_in6 from;
    int from_len = (int)sizeof(from);
    int n;

    if (buf == NULL || out_len == NULL || cap == 0) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (cap > 0x7fffffffu) {
        cap = 0x7fffffffu;
    }
    for (;;) {
        from_len = (int)sizeof(from);
        n = recvfrom(sock, (char *)buf, (int)cap, 0,
                     (struct sockaddr *)&from, &from_len);
        if (n > 0) {
            if (out_ip != NULL && out_ip_cap > 0) {
                if (inet_ntop(AF_INET6, &from.sin6_addr, out_ip,
                              (DWORD)out_ip_cap) == NULL) {
                    out_ip[0] = '\0';
                } else if (IN6_IS_ADDR_LINKLOCAL(&from.sin6_addr) &&
                           from.sin6_scope_id != 0 && out_ip_cap > 20) {
                    char suf[24];
                    snprintf(suf, sizeof(suf), "%%%u",
                             (unsigned)from.sin6_scope_id);
                    {
                        size_t cur = strlen(out_ip);
                        size_t add = strlen(suf);
                        if (cur + add + 1 <= out_ip_cap) {
                            memcpy(out_ip + cur, suf, add + 1);
                        }
                    }
                }
            }
            if (out_port != NULL) {
                *out_port = ntohs(from.sin6_port);
            }
            *out_len = (size_t)n;
            return SECNET_OK;
        }
        if (n < 0 && WSAGetLastError() == WSAEWOULDBLOCK) {
            int rc = wait_sock(sock, 0, timeout_ms, NULL);
            if (rc == 0) {
                *out_len = 0;
                return SECNET_ERR_TIMEOUT;
            }
            if (rc < 0) {
                *out_len = 0;
                return SECNET_ERR_IO;
            }
            continue;
        }
        *out_len = 0;
        return SECNET_ERR_IO;
    }
}

void secnet_sock_close(secnet_socket_t sock) {
    if (sock != SECNET_INVALID_SOCKET) {
        closesocket(sock);
    }
}

#endif
