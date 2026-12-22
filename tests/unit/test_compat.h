#ifndef SECNET_TEST_COMPAT_H
#define SECNET_TEST_COMPAT_H

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#ifndef _SSIZE_T_DEFINED
typedef SSIZE_T ssize_t;
#define _SSIZE_T_DEFINED 1
#endif
static inline void secnet_test_sleep_ms(unsigned ms) { Sleep(ms); }
static inline uint64_t secnet_test_now_ms(void) { return (uint64_t)GetTickCount64(); }
static inline void secnet_test_close_socket(int fd) { closesocket((SOCKET)fd); }
static inline int secnet_test_connect_raw(int fd, const struct sockaddr *sa, int len) {
    return connect((SOCKET)fd, sa, len) == 0 ? 0 : -1;
}
static inline int secnet_test_pton_v4(const char *s, struct in_addr *out) {
#if defined(_MSC_VER)
    return InetPtonA(AF_INET, s, out) == 1;
#else
    return inet_pton(AF_INET, s, out) == 1;
#endif
}
static inline int secnet_test_pton_v6(const char *s, void *out) {
#if defined(_MSC_VER)
    return InetPtonA(AF_INET6, s, out) == 1;
#else
    return inet_pton(AF_INET6, s, out) == 1;
#endif
}
#else
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
static inline void secnet_test_sleep_ms(unsigned ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    nanosleep(&ts, NULL);
}
static inline uint64_t secnet_test_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}
static inline void secnet_test_close_socket(int fd) { close(fd); }
static inline int secnet_test_connect_raw(int fd, const struct sockaddr *sa, int len) {
    return connect(fd, sa, len);
}
static inline int secnet_test_pton_v4(const char *s, struct in_addr *out) {
    return inet_pton(AF_INET, s, out) == 1;
}
static inline int secnet_test_pton_v6(const char *s, void *out) {
    return inet_pton(AF_INET6, s, out) == 1;
}
#endif

#endif
