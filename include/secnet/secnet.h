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
#elif defined(SECNET_BUILDING) && (defined(__GNUC__) || defined(__clang__))
#  define SECNET_API __attribute__((visibility("default")))
#else
#  define SECNET_API
#endif

#define SECNET_VERSION_MAJOR 1
#define SECNET_VERSION_MINOR 1
#define SECNET_VERSION_PATCH 4
#define SECNET_VERSION_STRING "1.1.4"
#define SECNET_ABI_VERSION 2u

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
    SECNET_ERR_INTERNAL = 12,
    SECNET_ERR_EXISTS = 13,
    SECNET_ERR_INTEGRITY = 14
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
    uint32_t max_queued_bytes;
} secnet_config_t;

typedef struct secnet_context secnet_context_t;
typedef struct secnet_connection secnet_connection_t;
typedef struct secnet_listener secnet_listener_t;
typedef struct secnet_operation secnet_operation_t;
typedef struct secnet_peer secnet_peer_t;
typedef struct secnet_session secnet_session_t;

typedef void (*secnet_io_cb)(void *user_data, secnet_status_t status, size_t transferred);

typedef enum secnet_conn_state {
    SECNET_CONN_CLOSED = 0,
    SECNET_CONN_CONNECTING = 1,
    SECNET_CONN_OPEN = 2,
    SECNET_CONN_FAILED = 3
} secnet_conn_state_t;

#define SECNET_HOST_MAX 256

typedef struct secnet_endpoint {
    char host[SECNET_HOST_MAX];
    uint16_t port;
} secnet_endpoint_t;

#define SECNET_FRAME_MAX_PAYLOAD_DEFAULT (1024u * 1024u)

typedef struct secnet_frame_header {
    uint32_t payload_len;
    uint8_t version;
    uint8_t flags;
} secnet_frame_header_t;

SECNET_API secnet_status_t secnet_frame_encode(const secnet_frame_header_t *hdr,
                                               uint8_t *out, size_t cap,
                                               size_t *out_len);
SECNET_API secnet_status_t secnet_frame_decode(const uint8_t *buf, size_t len,
                                               secnet_frame_header_t *hdr,
                                               size_t *consumed);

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

SECNET_API secnet_status_t secnet_listen(secnet_context_t *ctx,
                                          const secnet_endpoint_t *endpoint,
                                          uint32_t backlog,
                                          secnet_listener_t **out_listener);
SECNET_API secnet_status_t secnet_listener_accept(secnet_listener_t *listener,
                                                   uint32_t timeout_ms,
                                                   secnet_connection_t **out_conn);
SECNET_API void secnet_listener_close(secnet_listener_t *listener);

SECNET_API secnet_status_t secnet_connect(secnet_context_t *ctx,
                                           const secnet_endpoint_t *endpoint,
                                           uint32_t timeout_ms,
                                           secnet_connection_t **out_conn);
SECNET_API secnet_status_t secnet_connection_send(secnet_connection_t *conn,
                                                   const void *data, size_t len,
                                                   uint32_t timeout_ms,
                                                   size_t *out_sent);
SECNET_API secnet_status_t secnet_connection_recv(secnet_connection_t *conn,
                                                   void *buf, size_t cap,
                                                   uint32_t timeout_ms,
                                                   size_t *out_received);
SECNET_API secnet_conn_state_t secnet_connection_state(const secnet_connection_t *conn);
SECNET_API void secnet_connection_close(secnet_connection_t *conn);

SECNET_API secnet_status_t secnet_connection_send_frame(secnet_connection_t *conn,
                                                         uint8_t flags,
                                                         const void *payload,
                                                         uint32_t payload_len,
                                                         uint32_t timeout_ms,
                                                         size_t *out_frame_len);
SECNET_API secnet_status_t secnet_connection_recv_frame(secnet_connection_t *conn,
                                                         void *payload,
                                                         uint32_t cap,
                                                         uint32_t timeout_ms,
                                                         secnet_frame_header_t *out_hdr,
                                                         uint32_t *out_payload_len);
SECNET_API secnet_status_t secnet_connection_send_async(secnet_connection_t *conn,
                                                         const void *data,
                                                         size_t len,
                                                         uint32_t timeout_ms,
                                                         secnet_io_cb callback,
                                                         void *user_data,
                                                         secnet_operation_t **out_op);
#define SECNET_MESSAGE_FLAG 0x10u
SECNET_API secnet_status_t secnet_connection_send_message(secnet_connection_t *conn,
                                                           const void *data,
                                                           size_t len,
                                                           uint32_t timeout_ms);
SECNET_API secnet_status_t secnet_connection_recv_message(secnet_connection_t *conn,
                                                           void *buf,
                                                           size_t cap,
                                                           uint32_t timeout_ms,
                                                           size_t *out_len);
SECNET_API void secnet_operation_cancel(secnet_operation_t *op);
SECNET_API secnet_status_t secnet_context_poll(secnet_context_t *ctx,
                                               uint32_t timeout_ms);

typedef struct secnet_tls_context secnet_tls_context_t;

typedef enum secnet_tls_mode {
    SECNET_TLS_CLIENT = 1,
    SECNET_TLS_SERVER = 2
} secnet_tls_mode_t;

typedef struct secnet_tls_config {
    size_t struct_size;
    uint16_t abi_version;
    secnet_tls_mode_t mode;
    const char *ca_file;
    const char *ca_path;
    const char *cert_file;
    const char *key_file;
    const char *server_name;
    uint32_t handshake_timeout_ms;
    uint32_t shutdown_timeout_ms;
    /* Optional mutual TLS: server verifies client certs when set. */
    int require_client_cert;
    /* Client mode: cert_file/key_file are presented as client certificate. */
    /* Optional certificate fingerprint pinning (SHA-256 hex, lowercase). */
    const char *pinned_fingerprint;
} secnet_tls_config_t;

SECNET_API void secnet_tls_config_init(secnet_tls_config_t *config);
SECNET_API secnet_status_t secnet_tls_context_create(const secnet_tls_config_t *config,
                                                     secnet_tls_context_t **out_ctx);
SECNET_API void secnet_tls_context_destroy(secnet_tls_context_t *tls_ctx);
SECNET_API secnet_status_t secnet_connection_start_tls(secnet_connection_t *conn,
                                                       secnet_tls_context_t *tls_ctx,
                                                       const char *server_name,
                                                       uint32_t timeout_ms,
                                                       secnet_io_cb callback,
                                                       void *user_data,
                                                       secnet_operation_t **out_op);
SECNET_API secnet_status_t secnet_connection_shutdown_tls(secnet_connection_t *conn,
                                                          uint32_t timeout_ms,
                                                          secnet_io_cb callback,
                                                          void *user_data,
                                                          secnet_operation_t **out_op);
SECNET_API int secnet_connection_tls_established(const secnet_connection_t *conn);
SECNET_API secnet_status_t secnet_connection_tls_peer_fingerprint(const secnet_connection_t *conn,
                                                                    char *out_hex, size_t out_cap);

typedef enum secnet_peer_state {
    SECNET_PEER_DISCONNECTED = 0,
    SECNET_PEER_CONNECTING = 1,
    SECNET_PEER_CONNECTED = 2,
    SECNET_PEER_AUTHENTICATED = 3
} secnet_peer_state_t;

typedef enum secnet_session_state {
    SECNET_SESSION_IDLE = 0,
    SECNET_SESSION_ESTABLISHING = 1,
    SECNET_SESSION_ESTABLISHED = 2,
    SECNET_SESSION_CLOSING = 3,
    SECNET_SESSION_CLOSED = 4
} secnet_session_state_t;

#define SECNET_PEER_ID_MAX 64

typedef struct secnet_peer_info {
    char peer_id[SECNET_PEER_ID_MAX];
    secnet_endpoint_t endpoint;
    secnet_peer_state_t state;
    int authenticated;
    char cert_fingerprint[65];
} secnet_peer_info_t;

SECNET_API secnet_status_t secnet_peer_create(secnet_context_t *ctx,
                                               const secnet_endpoint_t *endpoint,
                                               secnet_peer_t **out_peer);
SECNET_API secnet_status_t secnet_peer_destroy(secnet_peer_t *peer);
SECNET_API secnet_status_t secnet_peer_get_info(const secnet_peer_t *peer,
                                                 secnet_peer_info_t *out_info);
SECNET_API secnet_status_t secnet_peer_set_connection(secnet_peer_t *peer,
                                                       secnet_connection_t *conn);
SECNET_API secnet_status_t secnet_peer_set_tls_context(secnet_peer_t *peer,
                                                        secnet_tls_context_t *tls_ctx);
SECNET_API secnet_connection_t *secnet_peer_get_connection(const secnet_peer_t *peer);

SECNET_API secnet_status_t secnet_session_create(secnet_context_t *ctx,
                                                  secnet_peer_t *peer,
                                                  secnet_session_t **out_session);
SECNET_API secnet_status_t secnet_session_destroy(secnet_session_t *session);
SECNET_API secnet_status_t secnet_session_get_state(const secnet_session_t *session);
SECNET_API secnet_status_t secnet_session_establish(secnet_session_t *session,
                                                     uint32_t timeout_ms,
                                                     secnet_io_cb callback,
                                                     void *user_data,
                                                     secnet_operation_t **out_op);
SECNET_API secnet_status_t secnet_session_close(secnet_session_t *session,
                                                 uint32_t timeout_ms,
                                                 secnet_io_cb callback,
                                                 void *user_data,
                                                 secnet_operation_t **out_op);
SECNET_API secnet_peer_t *secnet_session_get_peer(const secnet_session_t *session);

typedef struct secnet_transfer secnet_transfer_t;

typedef enum secnet_transfer_state {
    SECNET_XFER_IDLE = 0,
    SECNET_XFER_SENDING = 1,
    SECNET_XFER_RECEIVING = 2,
    SECNET_XFER_COMPLETED = 3,
    SECNET_XFER_FAILED = 4,
    SECNET_XFER_CANCELLED = 5
} secnet_transfer_state_t;

typedef enum secnet_transfer_role {
    SECNET_XFER_SENDER = 1,
    SECNET_XFER_RECEIVER = 2
} secnet_transfer_role_t;

#define SECNET_XFER_ID_MAX 36

typedef struct secnet_transfer_info {
    char transfer_id[SECNET_XFER_ID_MAX];
    secnet_transfer_role_t role;
    secnet_transfer_state_t state;
    uint64_t total_size;
    uint64_t transferred;
    uint32_t chunk_size;
    int completed;
} secnet_transfer_info_t;

typedef void (*secnet_transfer_progress_cb)(void *user_data,
                                             const secnet_transfer_info_t *info);

SECNET_API secnet_status_t secnet_transfer_create(secnet_context_t *ctx,
                                                   secnet_session_t *session,
                                                   secnet_transfer_role_t role,
                                                   uint64_t total_size,
                                                   uint32_t chunk_size,
                                                   secnet_transfer_progress_cb progress_cb,
                                                   void *user_data,
                                                   secnet_transfer_t **out_transfer);
SECNET_API secnet_status_t secnet_transfer_destroy(secnet_transfer_t *transfer);
SECNET_API secnet_status_t secnet_transfer_get_info(const secnet_transfer_t *transfer,
                                                     secnet_transfer_info_t *out_info);
SECNET_API secnet_status_t secnet_transfer_send(secnet_transfer_t *transfer,
                                                 const void *data, size_t len,
                                                 uint32_t timeout_ms,
                                                 size_t *out_sent);
SECNET_API secnet_status_t secnet_transfer_recv(secnet_transfer_t *transfer,
                                                 void *buf, size_t cap,
                                                 uint32_t timeout_ms,
                                                 size_t *out_received);
SECNET_API secnet_status_t secnet_transfer_cancel(secnet_transfer_t *transfer);
SECNET_API secnet_status_t secnet_transfer_pause(secnet_transfer_t *transfer);
SECNET_API secnet_status_t secnet_transfer_resume(secnet_transfer_t *transfer);

typedef struct secnet_file_transfer secnet_file_transfer_t;

typedef enum secnet_file_role {
    SECNET_FILE_SENDER = 1,
    SECNET_FILE_RECEIVER = 2
} secnet_file_role_t;

#define SECNET_FILE_NAME_MAX 255
#define SECNET_FILE_DEFAULT_CHUNK (64u * 1024u)
#define SECNET_FILE_MAX_CHUNK (1024u * 1024u)
#define SECNET_FILE_DEFAULT_MAX_SIZE (1024ull * 1024ull * 1024ull)

typedef void (*secnet_file_progress_cb)(void *user_data,
                                        uint64_t transferred,
                                        uint64_t total_size);

typedef struct secnet_file_config {
    size_t struct_size;
    uint16_t abi_version;
    secnet_file_role_t role;
    const char *path;
    uint64_t max_size;
    uint32_t chunk_size;
    uint32_t timeout_ms;
    secnet_file_progress_cb progress_cb;
    void *user_data;
    /* Optional lowercase SHA-256 hex (64 chars) pin for received file. */
    const char *expected_sha256;
} secnet_file_config_t;

typedef struct secnet_file_info {
    char name[SECNET_FILE_NAME_MAX + 1];
    secnet_file_role_t role;
    uint64_t transferred;
    uint64_t total_size;
    int completed;
    int cancelled;
    /* SHA-256 hex of the file content (empty if unavailable). */
    char sha256[65];
} secnet_file_info_t;

SECNET_API void secnet_file_config_init(secnet_file_config_t *config);
SECNET_API secnet_status_t secnet_file_create(secnet_context_t *ctx,
                                               secnet_session_t *session,
                                               const secnet_file_config_t *config,
                                               secnet_file_transfer_t **out);
SECNET_API secnet_status_t secnet_file_run(secnet_file_transfer_t *ft);
SECNET_API secnet_status_t secnet_file_cancel(secnet_file_transfer_t *ft);
SECNET_API secnet_status_t secnet_file_get_info(const secnet_file_transfer_t *ft,
                                                 secnet_file_info_t *out_info);
SECNET_API secnet_status_t secnet_file_destroy(secnet_file_transfer_t *ft);

typedef enum secnet_file_async_state {
    SECNET_FILE_ASYNC_CREATED = 0,
    SECNET_FILE_ASYNC_NEGOTIATING = 1,
    SECNET_FILE_ASYNC_ACTIVE = 2,
    SECNET_FILE_ASYNC_PAUSED = 3,
    SECNET_FILE_ASYNC_VERIFYING = 4,
    SECNET_FILE_ASYNC_COMPLETED = 5,
    SECNET_FILE_ASYNC_CANCELLED = 6,
    SECNET_FILE_ASYNC_FAILED = 7
} secnet_file_async_state_t;

/* Non-blocking file transfer: drive with repeated secnet_file_poll_async().
 * Uses the same META/RESUME/DATA/FIN/ERR protocol and SHA-256 verification as
 * secnet_file_run(); progress callbacks fire on each chunk. */
SECNET_API secnet_status_t secnet_file_start_async(secnet_file_transfer_t *ft);
SECNET_API secnet_status_t secnet_file_poll_async(secnet_file_transfer_t *ft,
                                                  uint32_t timeout_ms);
SECNET_API secnet_status_t secnet_file_pause_async(secnet_file_transfer_t *ft);
SECNET_API secnet_status_t secnet_file_resume_async(secnet_file_transfer_t *ft);
SECNET_API secnet_file_async_state_t secnet_file_async_state_of(
    const secnet_file_transfer_t *ft);

typedef struct secnet_discovery secnet_discovery_t;

#define SECNET_DISCOVERY_DEFAULT_PORT 47820
#define SECNET_DISCOVERY_DEFAULT_INTERVAL_MS 1000u
#define SECNET_DISCOVERY_DEFAULT_TTL_MS 5000u
#define SECNET_DISCOVERY_MAX_PEERS 64u

typedef struct secnet_discovery_config {
    size_t struct_size;
    uint16_t abi_version;
    uint16_t discovery_port;
    uint16_t service_port;
    const char *peer_id;
    uint32_t announce_interval_ms;
    uint32_t peer_ttl_ms;
    int enable_broadcast;
} secnet_discovery_config_t;

typedef struct secnet_discovered_peer {
    char peer_id[SECNET_PEER_ID_MAX];
    secnet_endpoint_t endpoint;
    uint64_t last_seen_ms;
} secnet_discovered_peer_t;

typedef void (*secnet_discovery_cb)(void *user_data,
                                    const secnet_discovered_peer_t *peer,
                                    int is_new);

SECNET_API void secnet_discovery_config_init(secnet_discovery_config_t *config);
SECNET_API secnet_status_t secnet_discovery_start(secnet_context_t *ctx,
                                                   const secnet_discovery_config_t *config,
                                                   secnet_discovery_cb callback,
                                                   void *user_data,
                                                   secnet_discovery_t **out_discovery);
SECNET_API secnet_status_t secnet_discovery_poll(secnet_discovery_t *discovery,
                                                  uint32_t timeout_ms);
SECNET_API secnet_status_t secnet_discovery_announce(secnet_discovery_t *discovery);
SECNET_API secnet_status_t secnet_discovery_get_peers(const secnet_discovery_t *discovery,
                                                       secnet_discovered_peer_t *out_peers,
                                                       size_t cap,
                                                       size_t *out_count);
SECNET_API void secnet_discovery_stop(secnet_discovery_t *discovery);

typedef struct secnet_relay secnet_relay_t;

#define SECNET_RELAY_ROOM_MAX 32
#define SECNET_RELAY_MAX_PAIRS 16

typedef struct secnet_relay_config {
    size_t struct_size;
    uint16_t abi_version;
    const char *bind_host;
    uint16_t port;
    uint32_t max_pairs;
    /* Optional shared secret; when set, clients must authenticate with the
     * same secret (HMAC-SHA256 keyed by room). NULL keeps legacy pairing. */
    const char *auth_secret;
} secnet_relay_config_t;

SECNET_API void secnet_relay_config_init(secnet_relay_config_t *config);
SECNET_API secnet_status_t secnet_relay_start(secnet_context_t *ctx,
                                               const secnet_relay_config_t *config,
                                               secnet_relay_t **out_relay);
SECNET_API secnet_status_t secnet_relay_poll(secnet_relay_t *relay,
                                             uint32_t timeout_ms);
SECNET_API void secnet_relay_stop(secnet_relay_t *relay);

SECNET_API secnet_status_t secnet_connection_connect_relay(secnet_context_t *ctx,
                                                            const secnet_endpoint_t *relay_endpoint,
                                                            const char *room,
                                                            uint32_t timeout_ms,
                                                            secnet_connection_t **out_conn);
SECNET_API secnet_status_t secnet_connection_connect_relay_auth(secnet_context_t *ctx,
                                                                const secnet_endpoint_t *relay_endpoint,
                                                                const char *room,
                                                                const char *auth_secret,
                                                                uint32_t timeout_ms,
                                                                secnet_connection_t **out_conn);

typedef struct secnet_stun_result {
    size_t struct_size;
    uint16_t abi_version;
    int mapped_present;
    char mapped_addr[64];
    uint16_t mapped_port;
    int xor_mapped_present;
    char xor_mapped_addr[64];
    uint16_t xor_mapped_port;
    int other_present;
    char other_addr[64];
    uint16_t other_port;
    uint8_t transaction_id[12];
} secnet_stun_result_t;

/* Performs one RFC 5389 STUN Binding transaction against a STUN server
 * (IP literal in `server->host`, IPv4 dotted or IPv6) over UDP and returns
 * the server-reflexive address. Blocks up to timeout_ms with bounded
 * retransmission. This is a client-side primitive only; it does not perform
 * ICE or TURN. Returns SECNET_ERR_TIMEOUT, SECNET_ERR_INVALID_ARGUMENT,
 * SECNET_ERR_IO, or SECNET_ERR_INTERNAL. */
SECNET_API secnet_status_t secnet_stun_binding(const secnet_endpoint_t *server,
                                                uint32_t timeout_ms,
                                                secnet_stun_result_t *out_result);

#ifdef __cplusplus
}
#endif

#endif
