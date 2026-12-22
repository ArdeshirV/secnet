#ifndef SECNET_TEST_COMPAT_H
#define SECNET_TEST_COMPAT_H

#ifdef _WIN32
#include <windows.h>
static void secnet_test_sleep_ms(unsigned ms) { Sleep(ms); }
#else
#include <time.h>
static void secnet_test_sleep_ms(unsigned ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    nanosleep(&ts, NULL);
}
#endif

#endif
