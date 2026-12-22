#ifndef SECNET_INTERNAL_H
#define SECNET_INTERNAL_H

#include "secnet/secnet.h"
#include "internal/secnet_socket.h"

#define SECNET_CONTEXT_MAGIC 0x53434E54u
#define SECNET_CONN_MAGIC 0x53434E43u
#define SECNET_LISTENER_MAGIC 0x53434E4Cu

struct secnet_operation {
    struct secnet_operation *next;
    secnet_connection_t *conn;
    uint8_t *data;
    size_t len;
    size_t sent;
    uint64_t deadline_ms;
    secnet_io_cb cb;
    void *user_data;
    int state;
    int kind;
};

#define SECNET_OP_SEND 0
#define SECNET_OP_TLS_HANDSHAKE 1
#define SECNET_OP_TLS_SHUTDOWN 2

struct secnet_connection {
    uint32_t magic;
    secnet_context_t *ctx;
    secnet_socket_t sock;
    secnet_conn_state_t state;
    struct secnet_connection *prev;
    struct secnet_connection *next;
    struct secnet_operation *ops_head;
    struct secnet_operation *ops_tail;
    size_t queued_bytes;
    uint32_t registry_index;
    void *tls;
    char peer_host[SECNET_HOST_MAX];
};

struct secnet_listener {
    uint32_t magic;
    secnet_context_t *ctx;
    secnet_socket_t sock;
    struct secnet_listener *prev;
    struct secnet_listener *next;
};

struct secnet_peer {
    uint32_t magic;
    secnet_context_t *ctx;
    char peer_id[SECNET_PEER_ID_MAX];
    secnet_endpoint_t endpoint;
    secnet_peer_state_t state;
    int authenticated;
    char cert_fingerprint[65];
    secnet_connection_t *conn;
    secnet_tls_context_t *tls_ctx;
    struct secnet_peer *prev;
    struct secnet_peer *next;
};

struct secnet_session {
    uint32_t magic;
    secnet_context_t *ctx;
    secnet_peer_t *peer;
    secnet_session_state_t state;
    secnet_io_cb establish_cb;
    void *establish_user_data;
    secnet_io_cb close_cb;
    void *close_user_data;
    struct secnet_session *prev;
    struct secnet_session *next;
};

struct secnet_context {
    uint32_t magic;
    secnet_config_t config;
    secnet_state_t state;
    secnet_event_cb event_cb;
    void *event_user_data;
    secnet_connection_t *conns;
    secnet_listener_t *listeners;
    secnet_peer_t *peers;
    secnet_session_t *sessions;
    secnet_transfer_t *transfers;
    secnet_file_transfer_t *file_transfers;
    secnet_discovery_t *discoveries;
    secnet_relay_t *relays;
    uint32_t conn_count;
};

void secnet_emit(secnet_context_t *ctx, secnet_event_type_t type,
                 secnet_status_t status, const char *message);
uint64_t secnet_now_ms(void);
void secnet_conn_register(secnet_context_t *ctx, secnet_connection_t *conn);
void secnet_conn_unregister(secnet_connection_t *conn);
void secnet_listener_register(secnet_context_t *ctx, secnet_listener_t *l);
void secnet_listener_unregister(secnet_listener_t *l);
void secnet_conn_destroy_internal(secnet_connection_t *conn);

void secnet_peer_register(secnet_context_t *ctx, secnet_peer_t *peer);
void secnet_peer_unregister(secnet_peer_t *peer);
void secnet_session_unregister(secnet_session_t *session);
void secnet_session_destroy_internal(secnet_session_t *session);

int secnet_session_is_busy(const secnet_session_t *session);
void secnet_file_async_free(secnet_file_transfer_t *ft);
void secnet_transfer_register(secnet_context_t *ctx, secnet_transfer_t *transfer);
void secnet_transfer_unregister(secnet_transfer_t *transfer);

#define SECNET_FILE_MAGIC 0x53434654u
#define SECNET_DISCOVERY_MAGIC 0x53434453u
#define SECNET_RELAY_MAGIC 0x5343524Cu

void secnet_file_register(secnet_context_t *ctx, secnet_file_transfer_t *ft);

/* Internal STUN response parser: returns 1 accepted, 0 ignore (foreign/
 * unrelated), -1 protocol/IO error, -2 STUN error response (AUTH). */
int secnet_stun_parse_response(const uint8_t *msg, size_t n,
                               const uint8_t expected_txid[12],
                               secnet_stun_result_t *out);
void secnet_file_unregister(secnet_file_transfer_t *ft);
void secnet_discovery_destroy(secnet_discovery_t *d);
void secnet_relay_destroy_internal(secnet_relay_t *r);

#define SECNET_PEER_MAGIC 0x53434E50u
#define SECNET_SESSION_MAGIC 0x53434E53u
#define SECNET_TRANSFER_MAGIC 0x53435846u

char *gen_peer_id(void);
char *gen_transfer_id(void);

struct secnet_transfer {
    uint32_t magic;
    secnet_context_t *ctx;
    secnet_session_t *session;
    char transfer_id[SECNET_XFER_ID_MAX];
    secnet_transfer_role_t role;
    secnet_transfer_state_t state;
    uint64_t total_size;
    uint64_t transferred;
    uint32_t chunk_size;
    uint32_t next_seq;
    uint32_t acked_seq;
    int paused;
    int in_callback;
    secnet_transfer_progress_cb progress_cb;
    void *progress_user_data;
    struct secnet_transfer *prev;
    struct secnet_transfer *next;
};

struct secnet_file_async;

struct secnet_file_transfer {
    uint32_t magic;
    secnet_context_t *ctx;
    secnet_session_t *session;
    secnet_file_role_t role;
    char name[SECNET_FILE_NAME_MAX + 1];
    char *path;
    char *temp_path;
    uint64_t total_size;
    uint64_t transferred;
    uint64_t max_size;
    uint32_t chunk_size;
    uint32_t timeout_ms;
    int completed;
    int cancelled;
    int failed;
    int in_callback;
    char expected_sha256[65];
    char sha256[65];
    secnet_file_progress_cb progress_cb;
    void *user_data;
    struct secnet_file_async *async;
    struct secnet_file_transfer *prev;
    struct secnet_file_transfer *next;
};

struct secnet_discovery {
    uint32_t magic;
    secnet_context_t *ctx;
    secnet_socket_t sock;
    secnet_socket_t sock6;
    char local_peer_id[SECNET_PEER_ID_MAX];
    uint16_t discovery_port;
    uint16_t service_port;
    uint32_t announce_interval_ms;
    uint32_t peer_ttl_ms;
    int enable_broadcast;
    uint64_t next_announce_ms;
    secnet_discovery_cb callback;
    void *user_data;
    secnet_discovered_peer_t peers[SECNET_DISCOVERY_MAX_PEERS];
    uint64_t peer_seen_ms[SECNET_DISCOVERY_MAX_PEERS];
    size_t peer_count;
    struct secnet_discovery *prev;
    struct secnet_discovery *next;
};

#define SECNET_RELAY_BUF_SIZE ((size_t)64u * 1024u)

enum secnet_relay_half_state {
    SECNET_RELAY_HALF_EMPTY = 0,
    SECNET_RELAY_HALF_HANDSHAKE = 1,
    SECNET_RELAY_HALF_WAITING = 2,
    SECNET_RELAY_HALF_PAIRED = 3
};

struct secnet_relay_half {
    int state;
    secnet_socket_t sock;
    int peer;
    uint64_t created_ms;
    char room[SECNET_RELAY_ROOM_MAX + 1];
    size_t room_len;
    uint8_t inbuf[SECNET_RELAY_BUF_SIZE];
    size_t in_len;
    size_t in_off;
};

struct secnet_relay {
    uint32_t magic;
    secnet_context_t *ctx;
    secnet_socket_t listener;
    uint32_t max_halves;
    struct secnet_relay_half *halves;
    int has_auth;
    uint8_t auth_key[64];
    size_t auth_key_len;
    struct secnet_relay *prev;
    struct secnet_relay *next;
};

#endif
