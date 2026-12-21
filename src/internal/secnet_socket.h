#ifndef SECNET_SOCKET_H
#define SECNET_SOCKET_H

#include "secnet/secnet.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET secnet_socket_t;
#define SECNET_INVALID_SOCKET INVALID_SOCKET
#else
typedef int secnet_socket_t;
#define SECNET_INVALID_SOCKET (-1)
#endif

int secnet_net_init(void);
void secnet_net_cleanup(void);

secnet_status_t secnet_sock_listen(const char *host, uint16_t port,
                                   uint32_t backlog, secnet_socket_t *out);
secnet_status_t secnet_sock_accept(secnet_socket_t listener, uint32_t timeout_ms,
                                   secnet_socket_t *out);
secnet_status_t secnet_sock_connect(const char *host, uint16_t port,
                                    uint32_t timeout_ms, secnet_socket_t *out);
secnet_status_t secnet_sock_wait(secnet_socket_t sock, int want_write, uint32_t timeout_ms);
int secnet_sock_wait_any(const secnet_socket_t *socks, const int *want_write,
                         size_t count, uint32_t timeout_ms);
secnet_status_t secnet_sock_send_try(secnet_socket_t sock, const void *data,
                                     size_t len, size_t *out_sent);
secnet_status_t secnet_sock_recv_try(secnet_socket_t sock, void *buf, size_t cap,
                                     size_t *out_received);
secnet_status_t secnet_sock_send(secnet_socket_t sock, const void *data,
                                 size_t len, uint32_t timeout_ms,
                                 size_t *out_sent);
secnet_status_t secnet_sock_recv(secnet_socket_t sock, void *buf, size_t cap,
                                 uint32_t timeout_ms, size_t *out_received);
secnet_status_t secnet_sock_udp_open(uint16_t port, secnet_socket_t *out);
secnet_status_t secnet_sock_udp_send(secnet_socket_t sock, const char *host,
                                     uint16_t port, const void *data, size_t len);
secnet_status_t secnet_sock_udp_recv(secnet_socket_t sock, void *buf, size_t cap,
                                     uint32_t timeout_ms, char *out_ip,
                                     size_t out_ip_cap, uint16_t *out_port,
                                     size_t *out_len);
/* IPv6 (dual-stack) UDP helpers for discovery. */
secnet_status_t secnet_sock_udp6_open(uint16_t port, secnet_socket_t *out);
secnet_status_t secnet_sock_udp6_send(secnet_socket_t sock, const char *host,
                                      uint16_t port, const void *data, size_t len);
secnet_status_t secnet_sock_udp6_recv(secnet_socket_t sock, void *buf, size_t cap,
                                      uint32_t timeout_ms, char *out_ip,
                                      size_t out_ip_cap, uint16_t *out_port,
                                      size_t *out_len);
void secnet_sock_close(secnet_socket_t sock);

#endif
