#define _POSIX_C_SOURCE 200809L
#include "secnet/secnet.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static void sleep_ms(unsigned ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    nanosleep(&ts, NULL);
}

static secnet_operation_t *g_op = NULL;
static int g_calls = 0;

static void on_io(void *ud, secnet_status_t st, size_t n) {
    (void)ud; (void)st; (void)n;
    g_calls++;
    /* The operation handle is valid during its callback; cancel is a safe no-op. */
    secnet_operation_cancel(g_op);
    secnet_operation_cancel(g_op);
}

int main(void) {
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    secnet_listener_t *listener = NULL;
    secnet_endpoint_t ep;
    secnet_connection_t *client = NULL, *server = NULL;
    uint16_t port;
    uint8_t data[8] = {0};

    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    memset(&ep, 0, sizeof(ep));
    strcpy(ep.host, "127.0.0.1");
    listener = NULL;
    for (port = 49600; port < 49700; port++) {
        ep.port = (uint16_t)port;
        if (secnet_listen(ctx, &ep, 8, &listener) == SECNET_OK) {
            break;
        }
    }
    assert(listener != NULL);
    assert(secnet_connect(ctx, &ep, 2000, &client) == SECNET_OK);
    assert(secnet_listener_accept(listener, 2000, &server) == SECNET_OK);

    assert(secnet_connection_send_async(client, data, sizeof(data), 1000,
                                        on_io, NULL, &g_op) == SECNET_OK);
    for (int i = 0; i < 200 && g_calls == 0; i++) {
        secnet_context_poll(ctx, 10);
        sleep_ms(1);
    }
    assert(g_calls == 1);

    /* Cancelling a queued operation on a still-live connection remains supported. */
    {
        secnet_operation_t *op = NULL;
        static int canceled = 0;
        static void (*unused)(void) = NULL;
        uint8_t big[1024];
        (void)unused;
        memset(big, 'x', sizeof(big));
        g_op = NULL; /* do not reuse the completion callback's stale handle */
        assert(secnet_connection_send_async(client, big, sizeof(big), 1000,
                                            on_io, &canceled, &op) == SECNET_OK);
        g_op = op; /* cancel happens before poll, so op is still live */
        secnet_operation_cancel(op);
    }

    secnet_connection_close(client);
    secnet_connection_close(server);
    secnet_listener_close(listener);
    secnet_destroy(ctx);
    printf("Operation cancel lifetime OK\n");
    return 0;
}
