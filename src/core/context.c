#include "internal/secnet_internal.h"
#include "internal/secnet_socket.h"
#include "internal/secnet_internal.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#define SECNET_DEFAULT_MAX_CONNECTIONS 64u
#define SECNET_DEFAULT_MAX_MESSAGE_SIZE (16u * 1024u * 1024u)
#define SECNET_DEFAULT_IO_TIMEOUT_MS 30000u
#define SECNET_DEFAULT_MAX_QUEUED_BYTES (4u * 1024u * 1024u)

void secnet_config_init(secnet_config_t *config) {
    if (config == NULL) {
        return;
    }
    memset(config, 0, sizeof(*config));
    config->struct_size = sizeof(*config);
    config->abi_version = SECNET_ABI_VERSION;
    config->max_connections = SECNET_DEFAULT_MAX_CONNECTIONS;
    config->max_message_size = SECNET_DEFAULT_MAX_MESSAGE_SIZE;
    config->io_timeout_ms = SECNET_DEFAULT_IO_TIMEOUT_MS;
    config->max_queued_bytes = SECNET_DEFAULT_MAX_QUEUED_BYTES;
}

void secnet_emit(secnet_context_t *ctx, secnet_event_type_t type,
                 secnet_status_t status, const char *message) {
    secnet_event_cb cb;
    void *user_data;
    secnet_event_t event;

    if (ctx == NULL) {
        return;
    }
    cb = ctx->event_cb;
    if (cb == NULL) {
        return;
    }
    user_data = ctx->event_user_data;
    event.type = type;
    event.status = status;
    event.message = message;
    cb(user_data, &event);
}

secnet_status_t secnet_create(const secnet_config_t *config,
                              secnet_context_t **out_ctx) {
    secnet_context_t *ctx;

    if (config == NULL || out_ctx == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (config->struct_size != sizeof(*config) ||
        config->abi_version != SECNET_ABI_VERSION) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (config->max_connections == 0 || config->max_message_size == 0 ||
        config->max_queued_bytes == 0) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (secnet_net_init() != 0) {
        return SECNET_ERR_INTERNAL;
    }

    ctx = (secnet_context_t *)calloc(1, sizeof(*ctx));
    if (ctx == NULL) {
        return SECNET_ERR_NOMEM;
    }
    ctx->magic = SECNET_CONTEXT_MAGIC;
    ctx->config = *config;
    ctx->state = SECNET_STATE_STOPPED;
    *out_ctx = ctx;
    return SECNET_OK;
}

static void ctx_cleanup_all(secnet_context_t *ctx) {
    fprintf(stderr, "ctx_cleanup_all: sessions=%p peers=%p listeners=%p conns=%p\n",
            (void*)ctx->sessions, (void*)ctx->peers, (void*)ctx->listeners, (void*)ctx->conns);
    fflush(stderr);
    /* Close all connections first (peers may hold connections) */
    fprintf(stderr, "ctx_cleanup_all: closing connections\n");
    fflush(stderr);
    while (ctx->conns != NULL) {
        fprintf(stderr, "ctx_cleanup_all: closing connection %p\n", (void*)ctx->conns);
        fflush(stderr);
        secnet_connection_close(ctx->conns);
    }
    fprintf(stderr, "ctx_cleanup_all: connections done\n");
    fflush(stderr);
    /* Close all sessions */
    while (ctx->sessions != NULL) {
        secnet_session_destroy(ctx->sessions);
    }
    /* Close all peers */
    fprintf(stderr, "ctx_cleanup_all: destroying peers\n");
    fflush(stderr);
    while (ctx->peers != NULL) {
        fprintf(stderr, "ctx_cleanup_all: peer head=%p next=%p\n",
                (void*)ctx->peers, (void*)ctx->peers->next);
        fflush(stderr);
        secnet_peer_destroy(ctx->peers);
    }
    fprintf(stderr, "ctx_cleanup_all: peers done\n");
    fflush(stderr);
    /* Close all listeners */
    while (ctx->listeners != NULL) {
        secnet_listener_close(ctx->listeners);
    }
}

void secnet_destroy(secnet_context_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    /* Clean up all resources regardless of state */
    ctx_cleanup_all(ctx);
    ctx->magic = 0;
    free(ctx);
}

secnet_status_t secnet_start(secnet_context_t *ctx) {
    if (ctx == NULL || ctx->magic != SECNET_CONTEXT_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (ctx->state == SECNET_STATE_RUNNING) {
        return SECNET_ERR_INVALID_STATE;
    }
    ctx->state = SECNET_STATE_RUNNING;
    secnet_emit(ctx, SECNET_EVENT_STARTED, SECNET_OK, "started");
    return SECNET_OK;
}

secnet_status_t secnet_stop(secnet_context_t *ctx) {
    if (ctx == NULL || ctx->magic != SECNET_CONTEXT_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (ctx->state != SECNET_STATE_RUNNING) {
        return SECNET_ERR_INVALID_STATE;
    }
    ctx->state = SECNET_STATE_STOPPED;
    secnet_emit(ctx, SECNET_EVENT_STOPPED, SECNET_OK, "stopped");
    return SECNET_OK;
}

secnet_state_t secnet_get_state(const secnet_context_t *ctx) {
    if (ctx == NULL || ctx->magic != SECNET_CONTEXT_MAGIC) {
        return SECNET_STATE_STOPPED;
    }
    return ctx->state;
}

secnet_status_t secnet_set_event_callback(secnet_context_t *ctx,
                                          secnet_event_cb callback,
                                          void *user_data) {
    if (ctx == NULL || ctx->magic != SECNET_CONTEXT_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    ctx->event_cb = callback;
    ctx->event_user_data = user_data;
    return SECNET_OK;
}
