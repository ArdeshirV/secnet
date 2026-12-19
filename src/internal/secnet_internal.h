#ifndef SECNET_INTERNAL_H
#define SECNET_INTERNAL_H

#include "secnet/secnet.h"

#define SECNET_CONTEXT_MAGIC 0x53434E54u

struct secnet_context {
    uint32_t magic;
    secnet_config_t config;
    secnet_state_t state;
    secnet_event_cb event_cb;
    void *event_user_data;
};

void secnet_emit(secnet_context_t *ctx, secnet_event_type_t type,
                 secnet_status_t status, const char *message);

#endif
