#ifndef SECNET_SECNET_H
#define SECNET_SECNET_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32) && defined(SECNET_SHARED)
#  if defined(SECNET_BUILDING)
#    define SECNET_API __declspec(dllexport)
#  else
#    define SECNET_API __declspec(dllimport)
#  endif
#else
#  define SECNET_API
#endif

#define SECNET_VERSION_MAJOR 0
#define SECNET_VERSION_MINOR 1
#define SECNET_VERSION_PATCH 0
#define SECNET_VERSION_STRING "0.1.0"
#define SECNET_ABI_VERSION 1u

typedef enum secnet_status {
    SECNET_OK = 0,
    SECNET_ERR_INVALID_ARGUMENT = 1,
    SECNET_ERR_NOMEM = 2,
    SECNET_ERR_INVALID_STATE = 3,
    SECNET_ERR_NOT_FOUND = 4,
    SECNET_ERR_TIMEOUT = 5,
    SECNET_ERR_CANCELLED = 6,
    SECNET_ERR_AGAIN = 7,
    SECNET_ERR_IO = 8,
    SECNET_ERR_LIMIT = 9,
    SECNET_ERR_AUTH = 10,
    SECNET_ERR_UNSUPPORTED = 11,
    SECNET_ERR_INTERNAL = 12
} secnet_status_t;

typedef enum secnet_state {
    SECNET_STATE_STOPPED = 0,
    SECNET_STATE_RUNNING = 1
} secnet_state_t;

typedef enum secnet_event_type {
    SECNET_EVENT_STARTED = 0,
    SECNET_EVENT_STOPPED = 1,
    SECNET_EVENT_ERROR = 2
} secnet_event_type_t;

typedef struct secnet_event {
    secnet_event_type_t type;
    secnet_status_t status;
    const char *message;
} secnet_event_t;

typedef void (*secnet_event_cb)(void *user_data, const secnet_event_t *event);

typedef struct secnet_config {
    size_t struct_size;
    uint16_t abi_version;
    uint32_t max_connections;
    uint32_t max_message_size;
    uint32_t io_timeout_ms;
    void *user_data;
} secnet_config_t;

typedef struct secnet_context secnet_context_t;

SECNET_API const char *secnet_version(void);
SECNET_API uint32_t secnet_abi_version(void);
SECNET_API const char *secnet_status_string(secnet_status_t status);

SECNET_API void secnet_config_init(secnet_config_t *config);
SECNET_API secnet_status_t secnet_create(const secnet_config_t *config,
                                         secnet_context_t **out_ctx);
SECNET_API void secnet_destroy(secnet_context_t *ctx);
SECNET_API secnet_status_t secnet_start(secnet_context_t *ctx);
SECNET_API secnet_status_t secnet_stop(secnet_context_t *ctx);
SECNET_API secnet_state_t secnet_get_state(const secnet_context_t *ctx);
SECNET_API secnet_status_t secnet_set_event_callback(secnet_context_t *ctx,
                                                     secnet_event_cb callback,
                                                     void *user_data);

#ifdef __cplusplus
}
#endif

#endif
