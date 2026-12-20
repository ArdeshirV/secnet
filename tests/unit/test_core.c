#include "secnet/secnet.h"

#include <assert.h>
#include <string.h>

static int g_events;

static void on_event(void *user_data, const secnet_event_t *event) {
    int *count = (int *)user_data;
    assert(event != NULL);
    assert(event->message != NULL);
    if (event->type == SECNET_EVENT_STARTED || event->type == SECNET_EVENT_STOPPED) {
        (*count)++;
    }
    (void)g_events;
}

int main(void) {
    secnet_config_t cfg;
    secnet_context_t *ctx = NULL;
    int events = 0;

    assert(strcmp(secnet_version(), SECNET_VERSION_STRING) == 0);
    assert(secnet_abi_version() == SECNET_ABI_VERSION);
    assert(strcmp(secnet_status_string(SECNET_OK), "ok") == 0);
    assert(secnet_status_string((secnet_status_t)999) != NULL);

    secnet_config_init(&cfg);
    assert(cfg.struct_size == sizeof(cfg));
    assert(cfg.abi_version == SECNET_ABI_VERSION);
    assert(cfg.max_connections > 0);
    assert(cfg.max_message_size > 0);
    assert(cfg.io_timeout_ms > 0);

    assert(secnet_create(NULL, &ctx) == SECNET_ERR_INVALID_ARGUMENT);
    assert(secnet_create(&cfg, NULL) == SECNET_ERR_INVALID_ARGUMENT);

    cfg.abi_version = 99;
    assert(secnet_create(&cfg, &ctx) == SECNET_ERR_INVALID_ARGUMENT);
    secnet_config_init(&cfg);

    cfg.max_connections = 0;
    assert(secnet_create(&cfg, &ctx) == SECNET_ERR_INVALID_ARGUMENT);
    secnet_config_init(&cfg);

    cfg.max_message_size = 0;
    assert(secnet_create(&cfg, &ctx) == SECNET_ERR_INVALID_ARGUMENT);
    secnet_config_init(&cfg);

    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(ctx != NULL);
    assert(secnet_get_state(ctx) == SECNET_STATE_STOPPED);
    assert(secnet_stop(ctx) == SECNET_ERR_INVALID_STATE);

    assert(secnet_set_event_callback(ctx, on_event, &events) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    assert(secnet_get_state(ctx) == SECNET_STATE_RUNNING);
    assert(secnet_start(ctx) == SECNET_ERR_INVALID_STATE);
    assert(events == 1);
    assert(secnet_stop(ctx) == SECNET_OK);
    assert(secnet_get_state(ctx) == SECNET_STATE_STOPPED);
    assert(events == 2);

    assert(secnet_set_event_callback(NULL, on_event, &events) == SECNET_ERR_INVALID_ARGUMENT);
    secnet_destroy(ctx);
    secnet_destroy(NULL);
    return 0;
}
