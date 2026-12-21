#define _POSIX_C_SOURCE 200809L
#include "internal/secnet_internal.h"
#include "internal/secnet_frame.h"
#include "internal/secnet_frame_internal.h"
#include "internal/secnet_hash.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define XFER_FILE_META   0x03u
#define XFER_FILE_RESUME 0x04u
#define XFER_FILE_DATA   0x05u
#define XFER_FILE_FIN    0x06u
#define XFER_FILE_ERR    0x07u

#ifdef _WIN32
#define xf_seek _fseeki64
#define xf_tell _ftelli64
#else
#define xf_seek fseeko
#define xf_tell ftello
#endif

/* Helpers defined in file.c */
int secnet_file_hex64_to_bytes(const char *hex, uint8_t out[32]);
void secnet_file_put_u16(uint8_t *p, uint16_t v);
uint16_t secnet_file_get_u16(const uint8_t *p);
void secnet_file_put_u32(uint8_t *p, uint32_t v);
uint32_t secnet_file_get_u32(const uint8_t *p);
void secnet_file_put_u64(uint8_t *p, uint64_t v);
uint64_t secnet_file_get_u64(const uint8_t *p);
int secnet_file_filename_safe(const char *name, size_t len);
int secnet_file_path_is_dir(const char *path);
int secnet_file_path_exists(const char *path);
char *secnet_file_join_path(const char *dir, const char *name);
secnet_status_t secnet_file_dest_absent(const char *dir, const char *name);
FILE *secnet_file_open_part_file(const char *dir, const char *part,
                                 int *out_resuming, uint64_t *out_offset);
secnet_status_t secnet_file_publish_part_file(const char *dir, const char *part,
                                              const char *name);
void secnet_file_remove_part_file(const char *dir, const char *part);
void secnet_file_report_progress(secnet_file_transfer_t *ft);
secnet_status_t secnet_file_send_error(secnet_connection_t *conn,
                                       secnet_status_t code, uint32_t timeout_ms);
secnet_connection_t *secnet_file_conn(const secnet_file_transfer_t *ft);

struct secnet_file_async {
    int state;
    /* receive accumulator */
    uint8_t *rbuf;
    size_t rlen;
    size_t rcap;
    /* send accumulator */
    uint8_t *wbuf;
    size_t wlen;
    size_t woff;
    size_t wcap;
    /* sender state */
    FILE *fp;
    uint64_t total;
    int sent_meta;
    int hash_done;
    int fin_sent;
    /* receiver state */
    FILE *ofp;
    char *dest;
    char *temp;
    char part_name[SECNET_FILE_NAME_MAX + 8];
    int resuming;
    int resume_sent;
    int meta_done;
    int fin_queued;
    secnet_sha256_t hasher;
    int hasher_init;
    char fin_hex[65];
};

void secnet_file_async_free(secnet_file_transfer_t *ft) {
    struct secnet_file_async *a;
    if (ft == NULL || ft->async == NULL) {
        return;
    }
    a = ft->async;
    if (a->fp != NULL) {
        fclose(a->fp);
    }
    if (a->ofp != NULL) {
        fclose(a->ofp);
    }
    if (a->hasher_init) {
        secnet_sha256_free(&a->hasher);
        a->hasher_init = 0;
    }
    free(a->rbuf);
    free(a->wbuf);
    free(a->dest);
    free(a->temp);
    free(a);
    ft->async = NULL;
}

static void async_fail(secnet_file_transfer_t *ft, secnet_status_t st) {
    if (st == SECNET_ERR_CANCELLED) {
        ft->cancelled = 1;
        ft->failed = 0;
    } else {
        ft->failed = 1;
    }
}

static int async_reserve(uint8_t **buf, size_t *cap, size_t need) {
    size_t ncap;
    uint8_t *nb;
    if (need <= *cap) {
        return 1;
    }
    ncap = *cap == 0 ? 1024 : *cap;
    while (ncap < need) {
        if (ncap > ((size_t)1 << 30)) {
            return 0;
        }
        ncap *= 2;
    }
    nb = (uint8_t *)realloc(*buf, ncap);
    if (nb == NULL) {
        return 0;
    }
    *buf = nb;
    *cap = ncap;
    return 1;
}

static secnet_status_t async_recv_raw(secnet_file_transfer_t *ft, uint8_t *buf,
                                      size_t cap, size_t *out, uint32_t timeout_ms) {
    secnet_connection_t *conn = secnet_file_conn(ft);
    if (conn == NULL || conn->magic != SECNET_CONN_MAGIC) {
        return SECNET_ERR_INVALID_STATE;
    }
    return secnet_connection_recv(conn, buf, cap, timeout_ms, out);
}

static secnet_status_t async_send_raw(secnet_file_transfer_t *ft,
                                      const uint8_t *data, size_t len,
                                      size_t *out, uint32_t timeout_ms) {
    secnet_connection_t *conn = secnet_file_conn(ft);
    if (conn == NULL || conn->magic != SECNET_CONN_MAGIC) {
        return SECNET_ERR_INVALID_STATE;
    }
    return secnet_connection_send(conn, data, len, timeout_ms, out);
}

/* Pulls bytes from the socket into rbuf until at least min_bytes are available
 * (when timeout_ms > 0) or a single read was attempted (timeout_ms == 0). */
static secnet_status_t async_fill(secnet_file_transfer_t *ft, size_t min_bytes,
                                  uint32_t timeout_ms) {
    struct secnet_file_async *a = ft->async;
    uint64_t deadline = timeout_ms == 0 ? 0 : secnet_now_ms() + timeout_ms;

    while (a->rlen < min_bytes) {
        size_t got = 0;
        secnet_status_t st;
        uint32_t tmo;

        if (!async_reserve(&a->rbuf, &a->rcap, a->rlen + 4096)) {
            return SECNET_ERR_NOMEM;
        }
        if (timeout_ms == 0) {
            tmo = 0;
        } else {
            uint64_t now = secnet_now_ms();
            tmo = now >= deadline ? 0 : (uint32_t)(deadline - now);
        }
        st = async_recv_raw(ft, a->rbuf + a->rlen, a->rcap - a->rlen, &got, tmo);
        if (st == SECNET_ERR_TIMEOUT || st == SECNET_ERR_AGAIN) {
            if (a->rlen >= min_bytes) {
                return SECNET_OK;
            }
            return SECNET_ERR_TIMEOUT;
        }
        if (st != SECNET_OK) {
            return st;
        }
        a->rlen += got;
        if (timeout_ms == 0) {
            break;
        }
    }
    return SECNET_OK;
}

/* Drains wbuf to the socket. Returns OK (buffer empty) or TIMEOUT (some
 * bytes remain) or error. */
static secnet_status_t async_flush(secnet_file_transfer_t *ft,
                                   uint32_t timeout_ms) {
    struct secnet_file_async *a = ft->async;
    uint64_t deadline = timeout_ms == 0 ? 0 : secnet_now_ms() + timeout_ms;

    while (a->woff < a->wlen) {
        size_t sent = 0;
        secnet_status_t st;
        uint32_t tmo;

        if (timeout_ms == 0) {
            tmo = 0;
        } else {
            uint64_t now = secnet_now_ms();
            tmo = now >= deadline ? 0 : (uint32_t)(deadline - now);
        }
        st = async_send_raw(ft, a->wbuf + a->woff, a->wlen - a->woff, &sent, tmo);
        a->woff += sent;
        if (st != SECNET_OK) {
            if (a->woff >= a->wlen) {
                a->wlen = 0;
                a->woff = 0;
            }
            if (st == SECNET_ERR_TIMEOUT || st == SECNET_ERR_AGAIN) {
                return SECNET_ERR_TIMEOUT;
            }
            return st;
        }
        if (timeout_ms == 0 && a->woff < a->wlen) {
            return SECNET_ERR_TIMEOUT;
        }
    }
    a->wlen = 0;
    a->woff = 0;
    return SECNET_OK;
}

static secnet_status_t async_queue_frame(secnet_file_transfer_t *ft,
                                         uint8_t flags, const void *payload,
                                         uint32_t len) {
    struct secnet_file_async *a = ft->async;
    secnet_frame_header_t h;
    size_t hl = 0;
    size_t need = SECNET_FRAME_HEADER_SIZE + (size_t)len;

    /* New frame is only queued when the previous one is fully flushed. */
    if (a->woff < a->wlen) {
        return SECNET_ERR_AGAIN;
    }
    if (!async_reserve(&a->wbuf, &a->wcap, need)) {
        return SECNET_ERR_NOMEM;
    }
    h.version = 1;
    h.flags = flags;
    h.payload_len = len;
    if (secnet_frame_encode(&h, a->wbuf, SECNET_FRAME_HEADER_SIZE, &hl) != SECNET_OK) {
        return SECNET_ERR_INTERNAL;
    }
    if (len > 0 && payload != NULL) {
        memcpy(a->wbuf + SECNET_FRAME_HEADER_SIZE, payload, len);
    }
    a->wlen = need;
    a->woff = 0;
    return SECNET_OK;
}

/* Takes one complete frame from rbuf if available; otherwise fills/waits.
 * Returns OK (frame ready, payload points into rbuf), AGAIN (no complete
 * frame yet, non-blocking), TIMEOUT, or an error. */
static secnet_status_t async_take_frame(secnet_file_transfer_t *ft,
                                        secnet_frame_header_t *hdr,
                                        uint8_t **payload,
                                        uint32_t max_payload,
                                        uint32_t timeout_ms) {
    struct secnet_file_async *a = ft->async;
    secnet_status_t st;
    size_t hdr_len = SECNET_FRAME_HEADER_SIZE;

    if (a->rlen < hdr_len) {
        if (timeout_ms == 0 && a->rlen == 0) {
            /* attempt one non-blocking read */
            st = async_fill(ft, hdr_len, 0);
        } else if (timeout_ms == 0) {
            return SECNET_ERR_AGAIN;
        } else {
            st = async_fill(ft, hdr_len, timeout_ms);
        }
        if (st != SECNET_OK) {
            if (st == SECNET_ERR_TIMEOUT) {
                return timeout_ms == 0 ? SECNET_ERR_AGAIN : SECNET_ERR_TIMEOUT;
            }
            return st;
        }
        if (a->rlen < hdr_len) {
            return SECNET_ERR_AGAIN;
        }
    }
    {
        size_t consumed = 0;
        st = secnet_frame_decode(a->rbuf, a->rlen, hdr, &consumed);
    }
    if (st != SECNET_OK) {
        return st; /* UNSUPPORTED / LIMIT -> protocol failure */
    }
    if (hdr->payload_len > max_payload) {
        return SECNET_ERR_LIMIT;
    }
    if (a->rlen < hdr_len + hdr->payload_len) {
        if (timeout_ms == 0) {
            return SECNET_ERR_AGAIN;
        }
        st = async_fill(ft, hdr_len + hdr->payload_len, timeout_ms);
        if (st != SECNET_OK) {
            if (st == SECNET_ERR_TIMEOUT) {
                return SECNET_ERR_TIMEOUT;
            }
            return st;
        }
        if (a->rlen < hdr_len + hdr->payload_len) {
            return SECNET_ERR_AGAIN;
        }
    }
    *payload = a->rbuf + hdr_len;
    return SECNET_OK;
}

static void async_consume_frame(secnet_file_transfer_t *ft,
                                const secnet_frame_header_t *hdr) {
    struct secnet_file_async *a = ft->async;
    size_t used = SECNET_FRAME_HEADER_SIZE + hdr->payload_len;
    size_t rem;
    if (used > a->rlen) {
        used = a->rlen;
    }
    rem = a->rlen - used;
    if (rem > 0) {
        memmove(a->rbuf, a->rbuf + used, rem);
    }
    a->rlen = rem;
}

/* ---------------- Sender ---------------- */

static secnet_status_t sender_step(secnet_file_transfer_t *ft,
                                   uint32_t timeout_ms) {
    struct secnet_file_async *a = ft->async;
    secnet_status_t st;
    uint8_t *payload = NULL;
    secnet_frame_header_t hdr;

    if (a->state == SECNET_FILE_ASYNC_CREATED) {
        long long fsz;
        a->fp = fopen(ft->path, "rb");
        if (a->fp == NULL) {
            (void)secnet_file_send_error(secnet_file_conn(ft), SECNET_ERR_IO,
                                         ft->timeout_ms);
            return SECNET_ERR_IO;
        }
        if (xf_seek(a->fp, 0, SEEK_END) != 0) {
            return SECNET_ERR_IO;
        }
        fsz = (long long)xf_tell(a->fp);
        if (fsz < 0 || (uint64_t)fsz > ft->max_size) {
            (void)secnet_file_send_error(secnet_file_conn(ft), SECNET_ERR_LIMIT,
                                         ft->timeout_ms);
            return SECNET_ERR_LIMIT;
        }
        ft->total_size = (uint64_t)fsz;
        a->total = ft->total_size;
        if (xf_seek(a->fp, 0, SEEK_SET) != 0) {
            return SECNET_ERR_IO;
        }
        /* Pre-pass SHA-256 */
        {
            secnet_sha256_t h;
            uint8_t *hb = (uint8_t *)malloc(ft->chunk_size);
            if (hb == NULL) {
                return SECNET_ERR_NOMEM;
            }
            if (secnet_sha256_init(&h) != SECNET_OK) {
                free(hb);
                return SECNET_ERR_INTERNAL;
            }
            for (;;) {
                size_t got = fread(hb, 1, ft->chunk_size, a->fp);
                if (got == 0) {
                    if (ferror(a->fp)) {
                        free(hb);
                        secnet_sha256_free(&h);
                        return SECNET_ERR_IO;
                    }
                    break;
                }
                secnet_sha256_update(&h, hb, got);
            }
            free(hb);
            if (secnet_sha256_final_hex(&h, ft->sha256) != SECNET_OK) {
                return SECNET_ERR_INTERNAL;
            }
            if (xf_seek(a->fp, 0, SEEK_SET) != 0) {
                return SECNET_ERR_IO;
            }
        }
        a->hash_done = 1;
        a->state = SECNET_FILE_ASYNC_NEGOTIATING;
    }

    if (a->state == SECNET_FILE_ASYNC_NEGOTIATING && !a->sent_meta) {
        uint8_t meta[2 + 8 + SECNET_FILE_NAME_MAX + 1];
        size_t name_len = strlen(ft->name);
        if (name_len == 0 || name_len > SECNET_FILE_NAME_MAX) {
            return SECNET_ERR_INVALID_ARGUMENT;
        }
        if (a->woff < a->wlen) {
            st = async_flush(ft, timeout_ms);
            if (st != SECNET_OK) {
                return st;
            }
        }
        secnet_file_put_u16(meta, (uint16_t)name_len);
        secnet_file_put_u64(meta + 2, a->total);
        memcpy(meta + 10, ft->name, name_len);
        st = async_queue_frame(ft, XFER_FILE_META, meta,
                               (uint32_t)(10 + name_len));
        if (st != SECNET_OK) {
            return st;
        }
        a->sent_meta = 1;
    }
    if (a->woff < a->wlen) {
        st = async_flush(ft, timeout_ms);
        if (st != SECNET_OK) {
            return st;
        }
    }

    if (a->state == SECNET_FILE_ASYNC_NEGOTIATING && a->sent_meta) {
        /* Wait for RESUME frame from receiver. */
        st = async_take_frame(ft, &hdr, &payload, 8, timeout_ms);
        if (st == SECNET_ERR_AGAIN || st == SECNET_ERR_TIMEOUT) {
            return st;
        }
        if (st != SECNET_OK) {
            return st;
        }
        if (hdr.flags == XFER_FILE_ERR && hdr.payload_len == 4) {
            secnet_status_t code = (secnet_status_t)secnet_file_get_u32(payload);
            async_consume_frame(ft, &hdr);
            return code == SECNET_OK ? SECNET_ERR_IO : code;
        }
        if (hdr.flags != XFER_FILE_RESUME || hdr.payload_len != 8) {
            return SECNET_ERR_INVALID_STATE;
        }
        {
            uint64_t offset = secnet_file_get_u64(payload);
            async_consume_frame(ft, &hdr);
            if (offset > a->total) {
                return SECNET_ERR_INVALID_STATE;
            }
            if (xf_seek(a->fp, (long long)offset, SEEK_SET) != 0) {
                return SECNET_ERR_IO;
            }
            ft->transferred = offset;
            a->state = SECNET_FILE_ASYNC_ACTIVE;
            secnet_file_report_progress(ft);
        }
    }

    if (a->state == SECNET_FILE_ASYNC_ACTIVE) {
        if (ft->cancelled) {
            async_fail(ft, SECNET_ERR_CANCELLED);
            return SECNET_ERR_CANCELLED;
        }
        if (ft->transferred >= a->total && !a->fin_sent) {
            if (a->woff < a->wlen) {
                st = async_flush(ft, timeout_ms);
                if (st != SECNET_OK) {
                    return st;
                }
            }
            {
                uint8_t fin[8 + 32];
                uint8_t raw[32];
                secnet_file_put_u64(fin, a->total);
                if (secnet_file_hex64_to_bytes(ft->sha256, raw) != 0) {
                    return SECNET_ERR_INTERNAL;
                }
                memcpy(fin + 8, raw, 32);
                st = async_queue_frame(ft, XFER_FILE_FIN, fin, sizeof(fin));
                if (st != SECNET_OK) {
                    return st;
                }
                a->fin_sent = 1;
                a->state = SECNET_FILE_ASYNC_VERIFYING;
            }
        }
    }

    if (a->state == SECNET_FILE_ASYNC_VERIFYING) {
        if (a->woff < a->wlen) {
            st = async_flush(ft, timeout_ms);
            if (st != SECNET_OK) {
                return st;
            }
        }
        /* Wait for FIN ack. */
        st = async_take_frame(ft, &hdr, &payload, 8, timeout_ms);
        if (st == SECNET_ERR_AGAIN || st == SECNET_ERR_TIMEOUT) {
            return st;
        }
        if (st != SECNET_OK) {
            return st;
        }
        if (hdr.flags == XFER_FILE_ERR && hdr.payload_len == 4) {
            secnet_status_t code = (secnet_status_t)secnet_file_get_u32(payload);
            async_consume_frame(ft, &hdr);
            return code == SECNET_OK ? SECNET_ERR_IO : code;
        }
        if (hdr.flags != XFER_FILE_FIN || hdr.payload_len != 8) {
            return SECNET_ERR_INVALID_STATE;
        }
        {
            uint64_t ack_total = secnet_file_get_u64(payload);
            async_consume_frame(ft, &hdr);
            if (ack_total != a->total) {
                return SECNET_ERR_INVALID_STATE;
            }
        }
        ft->completed = 1;
        a->state = SECNET_FILE_ASYNC_COMPLETED;
        secnet_file_report_progress(ft);
        return SECNET_OK;
    }

    /* ACTIVE: send chunks one per poll while possible. */
    if (a->state == SECNET_FILE_ASYNC_ACTIVE) {
        if (a->woff < a->wlen) {
            return async_flush(ft, timeout_ms);
        }
        if (ft->transferred < a->total) {
            uint64_t remaining = a->total - ft->transferred;
            size_t want = remaining > ft->chunk_size ? ft->chunk_size : (size_t)remaining;
            uint8_t *chunk;
            size_t got;
            if (a->wbuf == NULL ||
                !async_reserve(&a->wbuf, &a->wcap, 8 + want + SECNET_FRAME_HEADER_SIZE)) {
                if (a->wbuf == NULL) {
                    return SECNET_ERR_NOMEM;
                }
            }
            /* Read from file into a temp chunk buffer to keep frames atomic. */
            chunk = (uint8_t *)malloc(4 + want);
            if (chunk == NULL) {
                return SECNET_ERR_NOMEM;
            }
            got = fread(chunk, 1, want, a->fp);
            if (got == 0 || got != want) {
                free(chunk);
                return SECNET_ERR_IO;
            }
            {
                uint8_t *frame_payload = (uint8_t *)malloc(8 + got);
                if (frame_payload == NULL) {
                    free(chunk);
                    return SECNET_ERR_NOMEM;
                }
                secnet_file_put_u64(frame_payload, ft->transferred);
                memcpy(frame_payload + 8, chunk, got);
                free(chunk);
                st = async_queue_frame(ft, XFER_FILE_DATA, frame_payload,
                                       (uint32_t)(8 + got));
                free(frame_payload);
                if (st != SECNET_OK) {
                    return st;
                }
                ft->transferred += got;
                secnet_file_report_progress(ft);
            }
            return async_flush(ft, timeout_ms);
        }
        return async_flush(ft, timeout_ms);
    }
    return SECNET_OK;
}

/* ---------------- Receiver ---------------- */

static secnet_status_t receiver_step(secnet_file_transfer_t *ft,
                                     uint32_t timeout_ms) {
    struct secnet_file_async *a = ft->async;
    secnet_status_t st;
    secnet_frame_header_t hdr;
    uint8_t *payload = NULL;

    if (a->state == SECNET_FILE_ASYNC_CREATED) {
        a->state = SECNET_FILE_ASYNC_NEGOTIATING;
    }
    if (!a->meta_done) {
        st = async_take_frame(ft, &hdr, &payload, 2 + 8 + SECNET_FILE_NAME_MAX,
                              timeout_ms);
        if (st == SECNET_ERR_AGAIN || st == SECNET_ERR_TIMEOUT) {
            return st;
        }
        if (st != SECNET_OK) {
            return st;
        }
        if (hdr.flags == XFER_FILE_ERR && hdr.payload_len == 4) {
            secnet_status_t code = (secnet_status_t)secnet_file_get_u32(payload);
            async_consume_frame(ft, &hdr);
            return code == SECNET_OK ? SECNET_ERR_IO : code;
        }
        if (hdr.flags != XFER_FILE_META || hdr.payload_len < 10) {
            async_consume_frame(ft, &hdr);
            (void)secnet_file_send_error(secnet_file_conn(ft),
                                         SECNET_ERR_INVALID_STATE, ft->timeout_ms);
            return SECNET_ERR_INVALID_STATE;
        }
        {
            uint16_t name_len = secnet_file_get_u16(payload);
            uint64_t total_size = secnet_file_get_u64(payload + 2);
            if (name_len == 0 || (uint32_t)name_len + 10 > hdr.payload_len ||
                !secnet_file_filename_safe((const char *)payload + 10, name_len)) {
                async_consume_frame(ft, &hdr);
                (void)secnet_file_send_error(secnet_file_conn(ft),
                                             SECNET_ERR_INVALID_ARGUMENT, ft->timeout_ms);
                return SECNET_ERR_INVALID_ARGUMENT;
            }
            if (total_size > ft->max_size) {
                async_consume_frame(ft, &hdr);
                (void)secnet_file_send_error(secnet_file_conn(ft),
                                             SECNET_ERR_LIMIT, ft->timeout_ms);
                return SECNET_ERR_LIMIT;
            }
            memcpy(ft->name, payload + 10, name_len);
            ft->name[name_len] = '\0';
            ft->total_size = total_size;
            async_consume_frame(ft, &hdr);
        }
        if (!secnet_file_path_is_dir(ft->path)) {
            (void)secnet_file_send_error(secnet_file_conn(ft),
                                         SECNET_ERR_INVALID_ARGUMENT, ft->timeout_ms);
            return SECNET_ERR_INVALID_ARGUMENT;
        }
        a->dest = secnet_file_join_path(ft->path, ft->name);
        a->temp = secnet_file_join_path(ft->path, ft->name);
        if (a->dest == NULL || a->temp == NULL) {
            return SECNET_ERR_NOMEM;
        }
        snprintf(a->part_name, sizeof(a->part_name), "%s.part", ft->name);
#ifndef _WIN32
        {
            secnet_status_t dst = secnet_file_dest_absent(ft->path, ft->name);
            uint64_t offset = 0;
            if (dst != SECNET_OK) {
                (void)secnet_file_send_error(secnet_file_conn(ft), dst,
                                             ft->timeout_ms);
                return dst;
            }
            a->ofp = secnet_file_open_part_file(ft->path, a->part_name,
                                                &a->resuming, &offset);
            if (a->ofp == NULL) {
                (void)secnet_file_send_error(secnet_file_conn(ft), SECNET_ERR_IO,
                                             ft->timeout_ms);
                return SECNET_ERR_IO;
            }
            if (offset > ft->total_size) {
                (void)secnet_file_send_error(secnet_file_conn(ft),
                                             SECNET_ERR_INVALID_STATE, ft->timeout_ms);
                return SECNET_ERR_INVALID_STATE;
            }
            ft->transferred = offset;
        }
#else
        {
            size_t tl = strlen(a->temp);
            char *with_ext = (char *)malloc(tl + 6);
            struct stat stbuf;
            if (with_ext == NULL) {
                return SECNET_ERR_NOMEM;
            }
            memcpy(with_ext, a->temp, tl);
            memcpy(with_ext + tl, ".part", 6);
            free(a->temp);
            a->temp = with_ext;
            if (secnet_file_path_exists(a->dest)) {
                (void)secnet_file_send_error(secnet_file_conn(ft),
                                             SECNET_ERR_EXISTS, ft->timeout_ms);
                return SECNET_ERR_EXISTS;
            }
            if (secnet_file_path_exists(a->temp)) {
                if (stat(a->temp, &stbuf) != 0 || stbuf.st_size < 0) {
                    (void)secnet_file_send_error(secnet_file_conn(ft), SECNET_ERR_IO,
                                                 ft->timeout_ms);
                    return SECNET_ERR_IO;
                }
                ft->transferred = (uint64_t)stbuf.st_size;
                a->ofp = fopen(a->temp, "r+b");
                a->resuming = 1;
            } else {
                a->ofp = fopen(a->temp, "wb");
            }
            if (a->ofp == NULL) {
                return SECNET_ERR_IO;
            }
        }
#endif
        if (a->resuming && ft->transferred > 0) {
            if (xf_seek(a->ofp, (long long)ft->transferred, SEEK_SET) != 0) {
                return SECNET_ERR_IO;
            }
        }
        if (secnet_sha256_init(&a->hasher) != SECNET_OK) {
            return SECNET_ERR_INTERNAL;
        }
        a->hasher_init = 1;
        if (a->resuming && ft->transferred > 0) {
            uint8_t *hb = (uint8_t *)malloc(ft->chunk_size);
            uint64_t left = ft->transferred;
            if (hb == NULL) {
                return SECNET_ERR_NOMEM;
            }
            if (xf_seek(a->ofp, 0, SEEK_SET) != 0) {
                free(hb);
                return SECNET_ERR_IO;
            }
            while (left > 0) {
                size_t want = left > ft->chunk_size ? ft->chunk_size : (size_t)left;
                size_t got = fread(hb, 1, want, a->ofp);
                if (got != want) {
                    free(hb);
                    return SECNET_ERR_IO;
                }
                secnet_sha256_update(&a->hasher, hb, got);
                left -= got;
            }
            free(hb);
            if (xf_seek(a->ofp, (long long)ft->transferred, SEEK_SET) != 0) {
                return SECNET_ERR_IO;
            }
        }
        {
            uint8_t resume[8];
            secnet_file_put_u64(resume, ft->transferred);
            st = async_queue_frame(ft, XFER_FILE_RESUME, resume, sizeof(resume));
            if (st != SECNET_OK) {
                return st;
            }
            a->resume_sent = 1;
            a->meta_done = 1;
            a->state = SECNET_FILE_ASYNC_ACTIVE;
            secnet_file_report_progress(ft);
        }
    }

    if (a->woff < a->wlen) {
        st = async_flush(ft, timeout_ms);
        if (st != SECNET_OK) {
            return st;
        }
    }

    if (a->state == SECNET_FILE_ASYNC_ACTIVE) {
        if (ft->cancelled) {
            async_fail(ft, SECNET_ERR_CANCELLED);
            return SECNET_ERR_CANCELLED;
        }
        st = async_take_frame(ft, &hdr, &payload, ft->chunk_size + 8, timeout_ms);
        if (st == SECNET_ERR_AGAIN || st == SECNET_ERR_TIMEOUT) {
            return st;
        }
        if (st != SECNET_OK) {
            (void)secnet_file_send_error(secnet_file_conn(ft), st, ft->timeout_ms);
            return st;
        }
        if (hdr.flags == XFER_FILE_ERR && hdr.payload_len == 4) {
            secnet_status_t code = (secnet_status_t)secnet_file_get_u32(payload);
            async_consume_frame(ft, &hdr);
            return code == SECNET_OK ? SECNET_ERR_IO : code;
        }
        if (hdr.flags == XFER_FILE_FIN && hdr.payload_len == 8 + 32) {
            uint64_t fin_total = secnet_file_get_u64(payload);
            if (fin_total != ft->total_size || ft->transferred != ft->total_size) {
                async_consume_frame(ft, &hdr);
                (void)secnet_file_send_error(secnet_file_conn(ft),
                                             SECNET_ERR_INVALID_STATE, ft->timeout_ms);
                return SECNET_ERR_INVALID_STATE;
            }
            {
                size_t i;
                for (i = 0; i < 32; i++) {
                    snprintf(a->fin_hex + i * 2, 3, "%02x", payload[8 + i]);
                }
                a->fin_hex[64] = '\0';
            }
            async_consume_frame(ft, &hdr);
            a->state = SECNET_FILE_ASYNC_VERIFYING;
        } else if (hdr.flags != XFER_FILE_DATA || hdr.payload_len < 8) {
            async_consume_frame(ft, &hdr);
            (void)secnet_file_send_error(secnet_file_conn(ft),
                                         SECNET_ERR_INVALID_STATE, ft->timeout_ms);
            return SECNET_ERR_INVALID_STATE;
        } else {
            uint64_t chunk_off = secnet_file_get_u64(payload);
            size_t data_len = (size_t)hdr.payload_len - 8;
            if (chunk_off < ft->transferred &&
                chunk_off + data_len <= ft->transferred) {
                async_consume_frame(ft, &hdr);
                return SECNET_OK; /* duplicate, ignore */
            }
            if (chunk_off != ft->transferred) {
                async_consume_frame(ft, &hdr);
                (void)secnet_file_send_error(secnet_file_conn(ft),
                                             SECNET_ERR_INVALID_STATE, ft->timeout_ms);
                return SECNET_ERR_INVALID_STATE;
            }
            if (ft->transferred + data_len > ft->total_size) {
                async_consume_frame(ft, &hdr);
                (void)secnet_file_send_error(secnet_file_conn(ft),
                                             SECNET_ERR_LIMIT, ft->timeout_ms);
                return SECNET_ERR_LIMIT;
            }
            if (data_len > 0 &&
                fwrite(payload + 8, 1, data_len, a->ofp) != data_len) {
                async_consume_frame(ft, &hdr);
                (void)secnet_file_send_error(secnet_file_conn(ft), SECNET_ERR_IO,
                                             ft->timeout_ms);
                return SECNET_ERR_IO;
            }
            if (data_len > 0) {
                secnet_sha256_update(&a->hasher, payload + 8, data_len);
            }
            ft->transferred += data_len;
            async_consume_frame(ft, &hdr);
            secnet_file_report_progress(ft);
        }
    }

    if (a->state == SECNET_FILE_ASYNC_VERIFYING) {
        char got_hex[65];
        if (a->ofp == NULL) {
            return SECNET_ERR_INVALID_STATE;
        }
        if (fflush(a->ofp) != 0) {
            (void)secnet_file_send_error(secnet_file_conn(ft), SECNET_ERR_IO,
                                         ft->timeout_ms);
            return SECNET_ERR_IO;
        }
        fclose(a->ofp);
        a->ofp = NULL;
        if (secnet_sha256_final_hex(&a->hasher, got_hex) != SECNET_OK) {
            a->hasher_init = 0;
            return SECNET_ERR_INTERNAL;
        }
        a->hasher_init = 0;
        if (strcmp(a->fin_hex, got_hex) != 0 ||
            (ft->expected_sha256[0] != '\0' &&
             strcmp(a->fin_hex, ft->expected_sha256) != 0)) {
#ifndef _WIN32
            secnet_file_remove_part_file(ft->path, a->part_name);
#else
            (void)remove(a->temp);
#endif
            (void)secnet_file_send_error(secnet_file_conn(ft),
                                         SECNET_ERR_INTEGRITY, ft->timeout_ms);
            return SECNET_ERR_INTEGRITY;
        }
        memcpy(ft->sha256, a->fin_hex, sizeof(ft->sha256));
#ifndef _WIN32
        {
            secnet_status_t pst = secnet_file_publish_part_file(ft->path,
                                                                a->part_name,
                                                                ft->name);
            if (pst != SECNET_OK) {
                (void)secnet_file_send_error(secnet_file_conn(ft), pst,
                                             ft->timeout_ms);
                return pst;
            }
        }
#else
        if (secnet_file_path_exists(a->dest)) {
            (void)secnet_file_send_error(secnet_file_conn(ft), SECNET_ERR_EXISTS,
                                         ft->timeout_ms);
            return SECNET_ERR_EXISTS;
        }
        if (rename(a->temp, a->dest) != 0) {
            return SECNET_ERR_IO;
        }
#endif
        {
            uint8_t fin[8];
            secnet_file_put_u64(fin, ft->total_size);
            st = async_queue_frame(ft, XFER_FILE_FIN, fin, sizeof(fin));
            if (st != SECNET_OK) {
                return st;
            }
        }
        a->fin_queued = 1;
    }

    if (a->state == SECNET_FILE_ASYNC_VERIFYING && a->fin_queued) {
        if (a->woff < a->wlen) {
            st = async_flush(ft, timeout_ms);
            if (st != SECNET_OK) {
                return st;
            }
        }
        ft->completed = 1;
        a->state = SECNET_FILE_ASYNC_COMPLETED;
        secnet_file_report_progress(ft);
        return SECNET_OK;
    }

    return SECNET_OK;
}

/* ---------------- Public API ---------------- */

secnet_status_t secnet_file_start_async(secnet_file_transfer_t *ft) {
    struct secnet_file_async *a;
    secnet_connection_t *conn;

    if (ft == NULL || ft->magic != SECNET_FILE_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (ft->completed || ft->failed || ft->cancelled) {
        return SECNET_ERR_INVALID_STATE;
    }
    conn = secnet_file_conn(ft);
    if (conn == NULL || conn->magic != SECNET_CONN_MAGIC ||
        ft->session == NULL || ft->session->state != SECNET_SESSION_ESTABLISHED) {
        ft->failed = 1;
        return SECNET_ERR_INVALID_STATE;
    }
    if (ft->async != NULL) {
        return SECNET_ERR_INVALID_STATE;
    }
    a = (struct secnet_file_async *)calloc(1, sizeof(*a));
    if (a == NULL) {
        return SECNET_ERR_NOMEM;
    }
    a->state = SECNET_FILE_ASYNC_CREATED;
    ft->async = a;
    return SECNET_OK;
}

secnet_status_t secnet_file_poll_async(secnet_file_transfer_t *ft,
                                       uint32_t timeout_ms) {
    struct secnet_file_async *a;
    secnet_status_t st;

    if (ft == NULL || ft->magic != SECNET_FILE_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (ft->async == NULL) {
        return SECNET_ERR_INVALID_STATE;
    }
    a = ft->async;
    if (a->woff < a->wlen) {
        st = async_flush(ft, 0);
        if (st != SECNET_OK && st != SECNET_ERR_TIMEOUT) {
            async_fail(ft, st);
            a->state = SECNET_FILE_ASYNC_FAILED;
            return st;
        }
    }
    if (a->state == SECNET_FILE_ASYNC_COMPLETED) {
        return SECNET_OK;
    }
    if (a->state == SECNET_FILE_ASYNC_CANCELLED ||
        a->state == SECNET_FILE_ASYNC_FAILED) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (a->state == SECNET_FILE_ASYNC_PAUSED) {
        return SECNET_OK;
    }
    if (ft->role == SECNET_FILE_SENDER) {
        st = sender_step(ft, timeout_ms);
    } else {
        st = receiver_step(ft, timeout_ms);
    }
    if (st != SECNET_OK) {
        if (st == SECNET_ERR_AGAIN || st == SECNET_ERR_TIMEOUT) {
            return SECNET_OK;
        }
        async_fail(ft, st);
        a->state = (st == SECNET_ERR_CANCELLED) ? SECNET_FILE_ASYNC_CANCELLED
                                                : SECNET_FILE_ASYNC_FAILED;
        if (ft->role == SECNET_FILE_RECEIVER && a->state == SECNET_FILE_ASYNC_FAILED) {
            /* keep .part for resume except integrity failure which already removed it */
        }
        return st;
    }
    return SECNET_OK;
}

secnet_status_t secnet_file_pause_async(secnet_file_transfer_t *ft) {
    struct secnet_file_async *a;
    if (ft == NULL || ft->magic != SECNET_FILE_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (ft->async == NULL) {
        return SECNET_ERR_INVALID_STATE;
    }
    a = ft->async;
    if (a->state == SECNET_FILE_ASYNC_COMPLETED ||
        a->state == SECNET_FILE_ASYNC_CANCELLED ||
        a->state == SECNET_FILE_ASYNC_FAILED) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (a->state == SECNET_FILE_ASYNC_PAUSED) {
        return SECNET_OK;
    }
    a->state = SECNET_FILE_ASYNC_PAUSED;
    secnet_file_report_progress(ft);
    return SECNET_OK;
}

secnet_status_t secnet_file_resume_async(secnet_file_transfer_t *ft) {
    struct secnet_file_async *a;
    if (ft == NULL || ft->magic != SECNET_FILE_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (ft->async == NULL) {
        return SECNET_ERR_INVALID_STATE;
    }
    a = ft->async;
    if (a->state != SECNET_FILE_ASYNC_PAUSED) {
        return SECNET_ERR_INVALID_STATE;
    }
    a->state = (a->meta_done || a->sent_meta) ? SECNET_FILE_ASYNC_ACTIVE
                                              : SECNET_FILE_ASYNC_CREATED;
    secnet_file_report_progress(ft);
    return SECNET_OK;
}

secnet_file_async_state_t secnet_file_async_state_of(
    const secnet_file_transfer_t *ft) {
    if (ft == NULL || ft->magic != SECNET_FILE_MAGIC) {
        return SECNET_FILE_ASYNC_FAILED;
    }
    if (ft->async == NULL) {
        if (ft->completed) {
            return SECNET_FILE_ASYNC_COMPLETED;
        }
        if (ft->cancelled) {
            return SECNET_FILE_ASYNC_CANCELLED;
        }
        if (ft->failed) {
            return SECNET_FILE_ASYNC_FAILED;
        }
        return SECNET_FILE_ASYNC_CREATED;
    }
    return (secnet_file_async_state_t)ft->async->state;
}
