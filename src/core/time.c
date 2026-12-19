#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "internal/secnet_internal.h"

#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

uint64_t secnet_now_ms(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
#endif
}
