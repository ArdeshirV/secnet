#include "internal/secnet_internal.h"
#include "internal/secnet_frame.h"
#include "internal/secnet_frame_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SECNET_XFER_FLAG_DATA 0x01u
#define SECNET_XFER_FLAG_ACK  0x02u
#define SECNET_XFER_MAX_CHUNK (1024u * 1024u)

static void notify_progress(secnet_transfer_t *transfer) {
    if (transfer->progress_cb != NULL) {
        secnet_transfer_info_t info;
        memset(&info, 0, sizeof(info));
        snprintf(info.transfer_id, sizeof(info.transfer_id), "%s",
                 transfer->transfer_id);
        info.role = transfer->role;
        info.state = transfer->state;
        info.total_size = transfer->total_size;
        info.transferred = transfer->transferred;
        info.chunk_size = transfer->chunk_size;
        info.completed = (transfer->state == SECNET_XFER_COMPLETED);
        transfer->in_callback++;
        transfer->progress_cb(transfer->progress_user_data, &info);
        transfer->in_callback--;
    }
}

static void put_u32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t get_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static secnet_status_t send_chunk(secnet_connection_t *conn, uint32_t seq,
                                  const void *data, size_t len,
                                  uint32_t timeout_ms) {
    uint8_t *payload;
    secnet_status_t st;
    size_t frame_len = 0;

    if (len > SECNET_XFER_MAX_CHUNK) {
        return SECNET_ERR_LIMIT;
    }
    payload = (uint8_t *)malloc((size_t)len + 4);
    if (payload == NULL) {
        return SECNET_ERR_NOMEM;
    }
    put_u32_be(payload, seq);
    memcpy(payload + 4, data, len);
    st = secnet_connection_send_frame(conn, SECNET_XFER_FLAG_DATA,
                                      payload, (uint32_t)(len + 4),
                                      timeout_ms, &frame_len);
    free(payload);
    return st;
}

static secnet_status_t send_ack(secnet_connection_t *conn, uint32_t seq,
                                uint32_t timeout_ms) {
    uint8_t payload[4];
    size_t frame_len = 0;

    put_u32_be(payload, seq);
    return secnet_connection_send_frame(conn, SECNET_XFER_FLAG_ACK,
                                        payload, sizeof(payload),
                                        timeout_ms, &frame_len);
}

static secnet_status_t recv_chunk(secnet_connection_t *conn,
                                  uint32_t *out_seq,
                                  void *data, size_t cap,
                                  uint32_t timeout_ms,
                                  size_t *out_len) {
    uint8_t *payload;
    secnet_frame_header_t hdr;
    uint32_t payload_len = 0;
    secnet_status_t st;
    size_t data_len;

    if (cap > SECNET_XFER_MAX_CHUNK) {
        return SECNET_ERR_LIMIT;
    }
    payload = (uint8_t *)malloc((size_t)cap + 4);
    if (payload == NULL) {
        return SECNET_ERR_NOMEM;
    }
    st = secnet_connection_recv_frame(conn, payload, (uint32_t)(cap + 4),
                                      timeout_ms, &hdr, &payload_len);
    if (st != SECNET_OK) {
        free(payload);
        return st;
    }
    if (hdr.flags != SECNET_XFER_FLAG_DATA || payload_len < 4) {
        free(payload);
        return SECNET_ERR_INVALID_STATE;
    }
    data_len = payload_len - 4;
    if (data_len > cap) {
        free(payload);
        return SECNET_ERR_LIMIT;
    }
    *out_seq = get_u32_be(payload);
    if (data_len > 0) {
        memcpy(data, payload + 4, data_len);
    }
    *out_len = data_len;
    free(payload);
    return SECNET_OK;
}

static secnet_status_t recv_ack(secnet_connection_t *conn,
                                uint32_t *out_seq,
                                uint32_t timeout_ms) {
    uint8_t payload[4];
    secnet_frame_header_t hdr;
    uint32_t payload_len = 0;
    secnet_status_t st;

    st = secnet_connection_recv_frame(conn, payload, sizeof(payload),
                                      timeout_ms, &hdr, &payload_len);
    if (st != SECNET_OK) {
        return st;
    }
    if (hdr.flags != SECNET_XFER_FLAG_ACK || payload_len != sizeof(payload)) {
        return SECNET_ERR_INVALID_STATE;
    }
    *out_seq = get_u32_be(payload);
    return SECNET_OK;
}

secnet_status_t secnet_transfer_create(secnet_context_t *ctx,
                                       secnet_session_t *session,
                                       secnet_transfer_role_t role,
                                       uint64_t total_size,
                                       uint32_t chunk_size,
                                       secnet_transfer_progress_cb progress_cb,
                                       void *user_data,
                                       secnet_transfer_t **out_transfer) {
    secnet_transfer_t *transfer;

    if (ctx == NULL || ctx->magic != SECNET_CONTEXT_MAGIC ||
        session == NULL || session->magic != SECNET_SESSION_MAGIC ||
        out_transfer == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (ctx->state != SECNET_STATE_RUNNING) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (session->state != SECNET_SESSION_ESTABLISHED) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (secnet_session_is_busy(session)) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (role != SECNET_XFER_SENDER && role != SECNET_XFER_RECEIVER) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (chunk_size == 0 || chunk_size > SECNET_XFER_MAX_CHUNK) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (total_size == 0 || total_size > (64ull * 1024ull * 1024ull * 1024ull)) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }

    transfer = (secnet_transfer_t *)calloc(1, sizeof(*transfer));
    if (transfer == NULL) {
        return SECNET_ERR_NOMEM;
    }
    transfer->magic = SECNET_TRANSFER_MAGIC;
    transfer->ctx = ctx;
    transfer->session = session;
    snprintf(transfer->transfer_id, sizeof(transfer->transfer_id), "%s",
             gen_transfer_id());
    transfer->role = role;
    transfer->state = SECNET_XFER_IDLE;
    transfer->total_size = total_size;
    transfer->transferred = 0;
    transfer->chunk_size = chunk_size;
    transfer->next_seq = 0;
    transfer->acked_seq = 0;
    transfer->progress_cb = progress_cb;
    transfer->progress_user_data = user_data;
    secnet_transfer_register(ctx, transfer);
    *out_transfer = transfer;
    return SECNET_OK;
}

secnet_status_t secnet_transfer_destroy(secnet_transfer_t *transfer) {
    if (transfer == NULL || transfer->magic != SECNET_TRANSFER_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (transfer->in_callback > 0) {
        return SECNET_ERR_INVALID_STATE;
    }
    secnet_transfer_unregister(transfer);
    transfer->magic = 0;
    free(transfer);
    return SECNET_OK;
}

secnet_status_t secnet_transfer_get_info(const secnet_transfer_t *transfer,
                                         secnet_transfer_info_t *out_info) {
    if (transfer == NULL || transfer->magic != SECNET_TRANSFER_MAGIC ||
        out_info == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    memset(out_info, 0, sizeof(*out_info));
    snprintf(out_info->transfer_id, sizeof(out_info->transfer_id), "%s",
             transfer->transfer_id);
    out_info->role = transfer->role;
    out_info->state = transfer->state;
    out_info->total_size = transfer->total_size;
    out_info->transferred = transfer->transferred;
    out_info->chunk_size = transfer->chunk_size;
    out_info->completed = (transfer->state == SECNET_XFER_COMPLETED);
    return SECNET_OK;
}

secnet_status_t secnet_transfer_send(secnet_transfer_t *transfer,
                                     const void *data, size_t len,
                                     uint32_t timeout_ms,
                                     size_t *out_sent) {
    secnet_connection_t *conn;
    secnet_status_t st;
    uint32_t ack_seq = 0;

    if (transfer == NULL || transfer->magic != SECNET_TRANSFER_MAGIC ||
        data == NULL || out_sent == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (transfer->role != SECNET_XFER_SENDER) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (len == 0 || len > transfer->chunk_size) {
        return len == 0 ? SECNET_ERR_INVALID_ARGUMENT : SECNET_ERR_LIMIT;
    }
    if (transfer->state == SECNET_XFER_COMPLETED ||
        transfer->state == SECNET_XFER_FAILED ||
        transfer->state == SECNET_XFER_CANCELLED ||
        transfer->paused) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (transfer->session == NULL || transfer->session->peer == NULL ||
        transfer->session->peer->conn == NULL ||
        transfer->session->state != SECNET_SESSION_ESTABLISHED) {
        transfer->state = SECNET_XFER_FAILED;
        notify_progress(transfer);
        *out_sent = 0;
        return SECNET_ERR_INVALID_STATE;
    }
    if (transfer->transferred + len > transfer->total_size) {
        return SECNET_ERR_LIMIT;
    }
    conn = transfer->session->peer->conn;

    transfer->state = SECNET_XFER_SENDING;
    notify_progress(transfer);
    if (transfer->state == SECNET_XFER_CANCELLED) {
        *out_sent = 0;
        return SECNET_ERR_CANCELLED;
    }
    if (transfer->paused) {
        *out_sent = 0;
        return SECNET_ERR_AGAIN;
    }

    st = send_chunk(conn, transfer->next_seq, data, len, timeout_ms);
    if (st != SECNET_OK) {
        transfer->state = SECNET_XFER_FAILED;
        notify_progress(transfer);
        *out_sent = 0;
        return st;
    }

    st = recv_ack(conn, &ack_seq, timeout_ms);
    if (st != SECNET_OK || ack_seq != transfer->next_seq) {
        transfer->state = SECNET_XFER_FAILED;
        notify_progress(transfer);
        *out_sent = 0;
        return st != SECNET_OK ? st : SECNET_ERR_INVALID_STATE;
    }

    transfer->next_seq++;
    transfer->acked_seq = ack_seq;
    transfer->transferred += len;

    if (transfer->transferred >= transfer->total_size) {
        transfer->state = SECNET_XFER_COMPLETED;
    } else {
        transfer->state = SECNET_XFER_IDLE;
    }
    notify_progress(transfer);
    *out_sent = len;
    return SECNET_OK;
}

secnet_status_t secnet_transfer_recv(secnet_transfer_t *transfer,
                                     void *buf, size_t cap,
                                     uint32_t timeout_ms,
                                     size_t *out_received) {
    secnet_connection_t *conn;
    secnet_status_t st;
    uint32_t seq = 0;
    size_t len = 0;

    if (transfer == NULL || transfer->magic != SECNET_TRANSFER_MAGIC ||
        buf == NULL || out_received == NULL || cap == 0) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (transfer->role != SECNET_XFER_RECEIVER) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (transfer->state == SECNET_XFER_COMPLETED ||
        transfer->state == SECNET_XFER_FAILED ||
        transfer->state == SECNET_XFER_CANCELLED ||
        transfer->paused) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (transfer->session == NULL || transfer->session->peer == NULL ||
        transfer->session->peer->conn == NULL ||
        transfer->session->state != SECNET_SESSION_ESTABLISHED) {
        transfer->state = SECNET_XFER_FAILED;
        notify_progress(transfer);
        *out_received = 0;
        return SECNET_ERR_INVALID_STATE;
    }
    conn = transfer->session->peer->conn;

    transfer->state = SECNET_XFER_RECEIVING;
    notify_progress(transfer);
    if (transfer->state == SECNET_XFER_CANCELLED) {
        *out_received = 0;
        return SECNET_ERR_CANCELLED;
    }
    if (transfer->paused) {
        *out_received = 0;
        return SECNET_ERR_AGAIN;
    }

    st = recv_chunk(conn, &seq, buf, cap, timeout_ms, &len);
    if (st != SECNET_OK) {
        transfer->state = SECNET_XFER_FAILED;
        notify_progress(transfer);
        *out_received = 0;
        return st;
    }
    if (seq < transfer->next_seq) {
        /* Duplicate chunk: re-acknowledge and let the caller retry. */
        st = send_ack(conn, seq, timeout_ms);
        transfer->state = SECNET_XFER_IDLE;
        notify_progress(transfer);
        *out_received = 0;
        return st == SECNET_OK ? SECNET_ERR_AGAIN : st;
    }
    if (seq != transfer->next_seq) {
        transfer->state = SECNET_XFER_FAILED;
        notify_progress(transfer);
        *out_received = 0;
        return SECNET_ERR_INVALID_STATE;
    }
    if (len == 0 ||
        transfer->transferred > transfer->total_size ||
        len > transfer->total_size - transfer->transferred) {
        transfer->state = SECNET_XFER_FAILED;
        notify_progress(transfer);
        *out_received = 0;
        return len == 0 ? SECNET_ERR_INVALID_STATE : SECNET_ERR_LIMIT;
    }

    st = send_ack(conn, seq, timeout_ms);
    if (st != SECNET_OK) {
        transfer->state = SECNET_XFER_FAILED;
        notify_progress(transfer);
        *out_received = 0;
        return st;
    }

    transfer->next_seq++;
    transfer->transferred += len;

    if (transfer->transferred >= transfer->total_size) {
        transfer->state = SECNET_XFER_COMPLETED;
    } else {
        transfer->state = SECNET_XFER_IDLE;
    }
    notify_progress(transfer);
    *out_received = len;
    return SECNET_OK;
}

secnet_status_t secnet_transfer_cancel(secnet_transfer_t *transfer) {
    if (transfer == NULL || transfer->magic != SECNET_TRANSFER_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (transfer->state == SECNET_XFER_COMPLETED ||
        transfer->state == SECNET_XFER_FAILED ||
        transfer->state == SECNET_XFER_CANCELLED) {
        return SECNET_ERR_INVALID_STATE;
    }
    transfer->state = SECNET_XFER_CANCELLED;
    if (transfer->in_callback == 0) {
        notify_progress(transfer);
    }
    return SECNET_OK;
}

secnet_status_t secnet_transfer_pause(secnet_transfer_t *transfer) {
    if (transfer == NULL || transfer->magic != SECNET_TRANSFER_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (transfer->state != SECNET_XFER_IDLE &&
        transfer->state != SECNET_XFER_SENDING &&
        transfer->state != SECNET_XFER_RECEIVING) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (transfer->paused) {
        return SECNET_OK;
    }
    transfer->paused = 1;
    transfer->state = SECNET_XFER_IDLE;
    notify_progress(transfer);
    return SECNET_OK;
}

secnet_status_t secnet_transfer_resume(secnet_transfer_t *transfer) {
    if (transfer == NULL || transfer->magic != SECNET_TRANSFER_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (transfer->state != SECNET_XFER_IDLE) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (!transfer->paused) {
        return SECNET_ERR_INVALID_STATE;
    }
    transfer->paused = 0;
    notify_progress(transfer);
    return SECNET_OK;
}
