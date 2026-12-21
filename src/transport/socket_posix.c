#if !defined(__APPLE__)
#define _POSIX_C_SOURCE 200809L
#endif
#include "internal/secnet_socket.h"
#include "internal/secnet_socket_platform.h"

#ifndef _WIN32

#include <errno.h>
#include <fcntl.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#ifndef IFF_UP
#define IFF_UP 0x1
#endif
#ifndef IFF_LOOPBACK
#define IFF_LOOPBACK 0x8
#endif
#ifndef IFF_MULTICAST
#define IFF_MULTICAST 0x1000
#endif
#include <netdb.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#if defined(MSG_NOSIGNAL)
#define SECNET_SEND_FLAGS MSG_NOSIGNAL
#else
#define SECNET_SEND_FLAGS 0
#endif

int secnet_net_init(void) { return 0; }
void secnet_net_cleanup(void) {}

static secnet_status_t set_nonblocking(secnet_socket_t sock, int enable) {
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0) {
        return SECNET_ERR_IO;
    }
    if (enable) {
        flags |= O_NONBLOCK;
    } else {
        flags &= ~O_NONBLOCK;
    }
    if (fcntl(sock, F_SETFL, flags) < 0) {
        return SECNET_ERR_IO;
    }
#ifdef SO_NOSIGPIPE
    {
        int one = 1;
        (void)setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    }
#endif
    return SECNET_OK;
}

static int wait_fd(secnet_socket_t sock, short events, uint32_t timeout_ms, short *revents) {
    struct pollfd pfd;
    int rc;
    pfd.fd = sock;
    pfd.events = events;
    pfd.revents = 0;
    do {
        rc = poll(&pfd, 1, timeout_ms > 0x7fffffffu ? 0x7fffffff : (int)timeout_ms);
    } while (rc < 0 && errno == EINTR);
    if (revents != NULL) {
        *revents = pfd.revents;
    }
    if (rc == 0) {
        return 0;
    }
    if (rc < 0) {
        return -1;
    }
    return 1;
}

secnet_status_t secnet_sock_listen(const char *host, uint16_t port,
                                   uint32_t backlog, secnet_socket_t *out) {
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    char port_str[16];
    secnet_socket_t sock = SECNET_INVALID_SOCKET;
    int rc;
    int one = 1;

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
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(sock, res->ai_addr, res->ai_addrlen) != 0 ||
        listen(sock, backlog > 0 ? (int)backlog : 16) != 0) {
        freeaddrinfo(res);
        secnet_sock_close(sock);
        return SECNET_ERR_IO;
    }
    freeaddrinfo(res);
    rc = (int)set_nonblocking(sock, 1);
    if (rc != SECNET_OK) {
        secnet_sock_close(sock);
        return (secnet_status_t)rc;
    }
    *out = sock;
    return SECNET_OK;
}

secnet_status_t secnet_sock_accept(secnet_socket_t listener, uint32_t timeout_ms,
                                   secnet_socket_t *out) {
    short revents = 0;
    int rc;
    secnet_socket_t sock;

    if (out == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    rc = wait_fd(listener, POLLIN, timeout_ms, &revents);
    if (rc == 0) {
        return SECNET_ERR_TIMEOUT;
    }
    if (rc < 0) {
        return SECNET_ERR_IO;
    }
    do {
        sock = accept(listener, NULL, NULL);
    } while (sock < 0 && errno == EINTR);
    if (sock < 0) {
        return (errno == EAGAIN || errno == EWOULDBLOCK) ? SECNET_ERR_AGAIN : SECNET_ERR_IO;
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
        if (sock == SECNET_INVALID_SOCKET) {
            continue;
        }
        if (set_nonblocking(sock, 1) != SECNET_OK) {
            secnet_sock_close(sock);
            continue;
        }
        if (connect(sock, ai->ai_addr, ai->ai_addrlen) == 0) {
            *out = sock;
            status = SECNET_OK;
            break;
        }
        if (errno == EINPROGRESS) {
            short revents = 0;
            int rc = wait_fd(sock, POLLOUT, timeout_ms, &revents);
            int err = 0;
            socklen_t err_len = sizeof(err);
            if (rc == 0) {
                status = SECNET_ERR_TIMEOUT;
            } else if (rc > 0 &&
                       getsockopt(sock, SOL_SOCKET, SO_ERROR, &err, &err_len) == 0 &&
                       err == 0 &&
                       (revents & POLLOUT) != 0) {
                *out = sock;
                status = SECNET_OK;
                break;
            }
            if (status == SECNET_ERR_TIMEOUT) {
                secnet_sock_close(sock);
                break;
            }
        }
        secnet_sock_close(sock);
    }
    freeaddrinfo(res);
    return status;
}

secnet_status_t secnet_sock_wait(secnet_socket_t sock, int want_write, uint32_t timeout_ms) {
    short revents = 0;
    int rc = wait_fd(sock, want_write ? POLLOUT : POLLIN, timeout_ms, &revents);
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
    struct pollfd *pfds;
    size_t i;
    int rc;

    if (count == 0 || socks == NULL || want_write == NULL) {
        return 0;
    }
    if (count > 4096) {
        count = 4096;
    }
    pfds = (struct pollfd *)calloc(count, sizeof(*pfds));
    if (pfds == NULL) {
        return -1;
    }
    for (i = 0; i < count; i++) {
        pfds[i].fd = socks[i];
        pfds[i].events = want_write[i] ? POLLOUT : POLLIN;
        pfds[i].revents = 0;
    }
    do {
        rc = poll(pfds, (nfds_t)count, timeout_ms > 0x7fffffffu ? 0x7fffffff : (int)timeout_ms);
    } while (rc < 0 && errno == EINTR);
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
    const uint8_t *ptr = (const uint8_t *)data;
    size_t sent = 0;
    if (data == NULL || out_sent == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    while (sent < len) {
        ssize_t n = send(sock, ptr + sent, len - sent, SECNET_SEND_FLAGS);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        *out_sent = sent;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return sent > 0 ? SECNET_OK : SECNET_ERR_AGAIN;
        }
        return SECNET_ERR_IO;
    }
    *out_sent = sent;
    return SECNET_OK;
}

secnet_status_t secnet_sock_recv_try(secnet_socket_t sock, void *buf, size_t cap,
                                     size_t *out_received) {
    ssize_t n;
    if (buf == NULL || out_received == NULL || cap == 0) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    for (;;) {
        n = recv(sock, buf, cap, 0);
        if (n > 0) {
            *out_received = (size_t)n;
            return SECNET_OK;
        }
        if (n == 0) {
            *out_received = 0;
            return SECNET_ERR_IO;
        }
        if (errno == EINTR) {
            continue;
        }
        *out_received = 0;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return SECNET_ERR_AGAIN;
        }
        return SECNET_ERR_IO;
    }
}

secnet_status_t secnet_sock_send(secnet_socket_t sock, const void *data,
                                 size_t len, uint32_t timeout_ms,
                                 size_t *out_sent) {
    const uint8_t *ptr = (const uint8_t *)data;
    size_t sent = 0;

    if (data == NULL || out_sent == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    while (sent < len) {
        ssize_t n = send(sock, ptr + sent, len - sent, SECNET_SEND_FLAGS);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            short revents = 0;
            int rc = wait_fd(sock, POLLOUT, timeout_ms, &revents);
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
    ssize_t n;

    if (buf == NULL || out_received == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (cap == 0) {
        *out_received = 0;
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    for (;;) {
        n = recv(sock, buf, cap, 0);
        if (n > 0) {
            *out_received = (size_t)n;
            return SECNET_OK;
        }
        if (n == 0) {
            *out_received = 0;
            return SECNET_ERR_IO;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            short revents = 0;
            int rc = wait_fd(sock, POLLIN, timeout_ms, &revents);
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
    secnet_socket_t sock;
    int one = 1;

    if (out == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock == SECNET_INVALID_SOCKET) {
        return SECNET_ERR_IO;
    }
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    setsockopt(sock, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
    setsockopt(sock, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);
    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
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

    if (host == NULL || data == NULL || len == 0) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, host, &in) != 1) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    addr.sin_addr = in;
    if (sendto(sock, data, len, 0, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        return SECNET_ERR_IO;
    }
    return SECNET_OK;
}

secnet_status_t secnet_sock_udp_recv(secnet_socket_t sock, void *buf, size_t cap,
                                     uint32_t timeout_ms, char *out_ip,
                                     size_t out_ip_cap, uint16_t *out_port,
                                     size_t *out_len) {
    struct sockaddr_in from;
    socklen_t from_len = sizeof(from);
    ssize_t n;

    if (buf == NULL || out_len == NULL || cap == 0) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    for (;;) {
        from_len = sizeof(from);
        n = recvfrom(sock, buf, cap, 0, (struct sockaddr *)&from, &from_len);
        if (n > 0) {
            if (out_ip != NULL && out_ip_cap > 0) {
                if (inet_ntop(AF_INET, &from.sin_addr, out_ip, (socklen_t)out_ip_cap) == NULL) {
                    out_ip[0] = '\0';
                }
            }
            if (out_port != NULL) {
                *out_port = ntohs(from.sin_port);
            }
            *out_len = (size_t)n;
            return SECNET_OK;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            short revents = 0;
            int rc = wait_fd(sock, POLLIN, timeout_ms, &revents);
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



/* Finds the loopback interface index without assuming a portable name
 * ("lo" on Linux, "lo0" on macOS/BSD). */
static unsigned int pick_v6_loopback_if(void) {
    struct ifaddrs *ifap = NULL;
    struct ifaddrs *ifa;
    unsigned int lo = 0;

    if (getifaddrs(&ifap) == 0) {
        for (ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
            if (ifa->ifa_addr == NULL || ifa->ifa_name == NULL) {
                continue;
            }
            if ((ifa->ifa_flags & IFF_UP) && (ifa->ifa_flags & IFF_LOOPBACK)) {
                lo = if_nametoindex(ifa->ifa_name);
                if (lo != 0) {
                    break;
                }
            }
        }
        freeifaddrs(ifap);
    }
    if (lo != 0) {
        return lo;
    }
    lo = if_nametoindex("lo");
    if (lo != 0) {
        return lo;
    }
    return if_nametoindex("lo0");
}

/* Picks an UP multicast-capable non-loopback IPv6 interface, or loopback. */
static unsigned int pick_v6_mcast_if(void) {
    struct ifaddrs *ifap = NULL;
    struct ifaddrs *ifa;
    unsigned int chosen = 0;
    unsigned int lo = 0;

    if (getifaddrs(&ifap) != 0) {
        return pick_v6_loopback_if();
    }
    for (ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == NULL || ifa->ifa_name == NULL) {
            continue;
        }
        if (!(ifa->ifa_flags & IFF_UP)) {
            continue;
        }
        if (ifa->ifa_flags & IFF_LOOPBACK) {
            if (lo == 0) {
                lo = if_nametoindex(ifa->ifa_name);
            }
            continue;
        }
        if (!(ifa->ifa_flags & IFF_MULTICAST)) {
            continue;
        }
        if (ifa->ifa_addr->sa_family == AF_INET6 && chosen == 0) {
            chosen = if_nametoindex(ifa->ifa_name);
        }
    }
    freeifaddrs(ifap);
    if (chosen != 0) {
        return chosen;
    }
    if (lo != 0) {
        return lo;
    }
    return pick_v6_loopback_if();
}

secnet_status_t secnet_sock_udp6_open(uint16_t port, secnet_socket_t *out) {
    struct sockaddr_in6 addr;
    secnet_socket_t sock;
    int one = 1;
    struct ipv6_mreq mreq;

    if (out == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    sock = socket(AF_INET6, SOCK_DGRAM, 0);
    if (sock == SECNET_INVALID_SOCKET) {
        return SECNET_ERR_IO;
    }
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    setsockopt(sock, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
    setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_addr = in6addr_any;
    addr.sin6_port = htons(port);
    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        secnet_sock_close(sock);
        return SECNET_ERR_IO;
    }
    /* Join the all-nodes link-local multicast group on loopback so same-host
     * IPv6 discovery works; real interfaces use ff02::1 too. Failure is not fatal. */
    memset(&mreq, 0, sizeof(mreq));
    if (inet_pton(AF_INET6, "ff02::1", &mreq.ipv6mr_multiaddr) == 1) {
        unsigned int ifidx = pick_v6_mcast_if();
        if (ifidx != 0) {
            mreq.ipv6mr_interface = ifidx;
            (void)setsockopt(sock, IPPROTO_IPV6, IPV6_JOIN_GROUP, &mreq, sizeof(mreq));
        }
        if (ifidx != 0) {
            unsigned int loidx = pick_v6_loopback_if();
            if (loidx != 0 && loidx != ifidx) {
                mreq.ipv6mr_interface = loidx;
                (void)setsockopt(sock, IPPROTO_IPV6, IPV6_JOIN_GROUP, &mreq, sizeof(mreq));
            }
        }
    }
    setsockopt(sock, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &one, sizeof(one));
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
    unsigned int scope = 0;

    if (host == NULL || data == NULL || len == 0) {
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
        scope = pick_v6_mcast_if();
        if (scope == 0) {
            scope = pick_v6_loopback_if();
        }
        if (scope == 0) {
            scope = 1;
        }
    }
    addr.sin6_scope_id = scope;
    if (sendto(sock, data, len, 0, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        return SECNET_ERR_IO;
    }
    return SECNET_OK;
}

secnet_status_t secnet_sock_udp6_recv(secnet_socket_t sock, void *buf, size_t cap,
                                      uint32_t timeout_ms, char *out_ip,
                                      size_t out_ip_cap, uint16_t *out_port,
                                      size_t *out_len) {
    struct sockaddr_in6 from;
    socklen_t from_len = sizeof(from);
    ssize_t n;

    if (buf == NULL || out_len == NULL || cap == 0) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    for (;;) {
        from_len = sizeof(from);
        n = recvfrom(sock, buf, cap, 0, (struct sockaddr *)&from, &from_len);
        if (n > 0) {
            if (out_ip != NULL && out_ip_cap > 0) {
                if (inet_ntop(AF_INET6, &from.sin6_addr, out_ip,
                              (socklen_t)out_ip_cap) == NULL) {
                    out_ip[0] = '\0';
                } else if (IN6_IS_ADDR_LINKLOCAL(&from.sin6_addr) &&
                           from.sin6_scope_id != 0) {
                    /* Preserve scope for link-local addresses as zone suffix
                     * ("fe80::1%eth0" or "%N"), which getaddrinfo accepts. */
                    char zone[IF_NAMESIZE + 1];
                    char suf[24];
                    if (if_indextoname(from.sin6_scope_id, zone) != NULL) {
                        snprintf(suf, sizeof(suf), "%%%s", zone);
                    } else {
                        snprintf(suf, sizeof(suf), "%%%u",
                                 (unsigned)from.sin6_scope_id);
                    }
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
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            short revents = 0;
            int rc = wait_fd(sock, POLLIN, timeout_ms, &revents);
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
        close(sock);
    }
}

#endif
