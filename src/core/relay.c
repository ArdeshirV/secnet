#include "internal/secnet_internal.h"
#include "internal/secnet_socket.h"
#include "internal/secnet_hash.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RELAY_HS_MAGIC "SNRL"
static int ct_equal(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t diff = 0;
    size_t i;
    for (i = 0; i < n; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

#define RELAY_HS_AUTH_MAGIC "SNRA"
#define RELAY_HS_TAG_LEN 32u
#define RELAY_HS_MAX (5u + SECNET_RELAY_ROOM_MAX + RELAY_HS_TAG_LEN)
#define RELAY_HALF_TIMEOUT_MS 30000u

static void relay_register(secnet_context_t *ctx, secnet_relay_t *r) {
    r->prev = NULL;
    r->next = ctx->relays;
    if (ctx->relays != NULL) {
        ctx->relays->prev = r;
    }
    ctx->relays = r;
}

static void relay_unregister(secnet_relay_t *r) {
    secnet_context_t *ctx = r->ctx;
    if (ctx == NULL) {
        return;
    }
    if (r->prev != NULL) {
        r->prev->next = r->next;
    } else {
        ctx->relays = r->next;
    }
    if (r->next != NULL) {
        r->next->prev = r->prev;
    }
    r->prev = NULL;
    r->next = NULL;
}

static void half_close(struct secnet_relay_half *h) {
    if (h->sock != SECNET_INVALID_SOCKET) {
        secnet_sock_close(h->sock);
    }
    memset(h, 0, sizeof(*h));
    h->sock = SECNET_INVALID_SOCKET;
    h->state = SECNET_RELAY_HALF_EMPTY;
    h->peer = -1;
}

static void pair_close(secnet_relay_t *r, uint32_t idx) {
    struct secnet_relay_half *h = &r->halves[idx];
    int peer = h->peer;
    if (peer >= 0) {
        struct secnet_relay_half *p = &r->halves[peer];
        p->peer = -1;
        half_close(p);
    }
    half_close(h);
}

void secnet_relay_destroy_internal(secnet_relay_t *r) {
    uint32_t i;

    if (r == NULL || r->magic != SECNET_RELAY_MAGIC) {
        return;
    }
    for (i = 0; i < r->max_halves; i++) {
        if (r->halves[i].sock != SECNET_INVALID_SOCKET) {
            secnet_sock_close(r->halves[i].sock);
        }
    }
    free(r->halves);
    if (r->listener != SECNET_INVALID_SOCKET) {
        secnet_sock_close(r->listener);
    }
    relay_unregister(r);
    {
        volatile uint8_t *v = (volatile uint8_t *)r->auth_key;
        size_t n = sizeof(r->auth_key);
        while (n-- > 0) {
            *v++ = 0;
        }
        r->auth_key_len = 0;
        r->has_auth = 0;
    }
    r->magic = 0;
    free(r);
}

void secnet_relay_config_init(secnet_relay_config_t *config) {
    if (config == NULL) {
        return;
    }
    memset(config, 0, sizeof(*config));
    config->struct_size = sizeof(*config);
    config->abi_version = SECNET_ABI_VERSION;
    config->bind_host = "0.0.0.0";
    config->port = 47900;
    config->max_pairs = SECNET_RELAY_MAX_PAIRS;
    config->auth_secret = NULL;
}

secnet_status_t secnet_relay_start(secnet_context_t *ctx,
                                   const secnet_relay_config_t *config,
                                   secnet_relay_t **out_relay) {
    secnet_relay_t *r;
    secnet_socket_t listener = SECNET_INVALID_SOCKET;
    secnet_status_t st;
    uint32_t i;
    uint32_t max_halves;

    if (ctx == NULL || ctx->magic != SECNET_CONTEXT_MAGIC ||
        config == NULL || out_relay == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (config->struct_size != sizeof(*config) ||
        config->abi_version != SECNET_ABI_VERSION) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (ctx->state != SECNET_STATE_RUNNING) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (config->port == 0 || config->max_pairs == 0 ||
        config->max_pairs > SECNET_RELAY_MAX_PAIRS) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    st = secnet_sock_listen(config->bind_host != NULL ? config->bind_host : "",
                            config->port, config->max_pairs * 2, &listener);
    if (st != SECNET_OK) {
        return st;
    }
    max_halves = config->max_pairs * 2;
    r = (secnet_relay_t *)calloc(1, sizeof(*r));
    if (r == NULL) {
        secnet_sock_close(listener);
        return SECNET_ERR_NOMEM;
    }
    r->halves = (struct secnet_relay_half *)calloc(max_halves, sizeof(*r->halves));
    if (r->halves == NULL) {
        secnet_sock_close(listener);
        free(r);
        return SECNET_ERR_NOMEM;
    }
    for (i = 0; i < max_halves; i++) {
        r->halves[i].sock = SECNET_INVALID_SOCKET;
        r->halves[i].state = SECNET_RELAY_HALF_EMPTY;
        r->halves[i].peer = -1;
    }
    if (config->auth_secret != NULL) {
        size_t sl = strlen(config->auth_secret);
        if (sl == 0 || sl > sizeof(r->auth_key)) {
            free(r->halves);
            secnet_sock_close(listener);
            free(r);
            return SECNET_ERR_INVALID_ARGUMENT;
        }
        memcpy(r->auth_key, config->auth_secret, sl);
        r->auth_key_len = sl;
        r->has_auth = 1;
    }
    r->magic = SECNET_RELAY_MAGIC;
    r->ctx = ctx;
    r->listener = listener;
    r->max_halves = max_halves;
    relay_register(ctx, r);
    *out_relay = r;
    return SECNET_OK;
}

static int half_alloc(secnet_relay_t *r, secnet_socket_t sock) {
    uint32_t i;
    for (i = 0; i < r->max_halves; i++) {
        if (r->halves[i].state == SECNET_RELAY_HALF_EMPTY) {
            struct secnet_relay_half *h = &r->halves[i];
            memset(h, 0, sizeof(*h));
            h->sock = sock;
            h->state = SECNET_RELAY_HALF_HANDSHAKE;
            h->peer = -1;
            h->created_ms = secnet_now_ms();
            return (int)i;
        }
    }
    return -1;
}

static void relay_accept(secnet_relay_t *r) {
    for (;;) {
        secnet_socket_t sock = SECNET_INVALID_SOCKET;
        secnet_status_t st = secnet_sock_accept(r->listener, 0, &sock);
        if (st != SECNET_OK) {
            return;
        }
        if (half_alloc(r, sock) < 0) {
            secnet_sock_close(sock);
            return;
        }
    }
}

static void half_compact(struct secnet_relay_half *h) {
    if (h->in_off > 0) {
        size_t rem = h->in_len - h->in_off;
        if (rem > 0) {
            memmove(h->inbuf, h->inbuf + h->in_off, rem);
        }
        h->in_len = rem;
        h->in_off = 0;
    }
}

static int half_read(struct secnet_relay_half *h) {
    size_t got = 0;
    secnet_status_t st;

    if (h->in_len >= SECNET_RELAY_BUF_SIZE) {
        return 0;
    }
    half_compact(h);
    st = secnet_sock_recv_try(h->sock, h->inbuf + h->in_len,
                              (size_t)SECNET_RELAY_BUF_SIZE - h->in_len, &got);
    if (st == SECNET_ERR_AGAIN) {
        return 0;
    }
    if (st != SECNET_OK) {
        return -1;
    }
    h->in_len += got;
    return 1;
}

static int half_parse_handshake(secnet_relay_t *r, struct secnet_relay_half *h) {
    size_t room_len;
    int auth = 0;

    if (h->in_len - h->in_off < 5) {
        return 0;
    }
    if (memcmp(h->inbuf + h->in_off, RELAY_HS_AUTH_MAGIC, 4) == 0) {
        auth = 1;
    } else if (memcmp(h->inbuf + h->in_off, RELAY_HS_MAGIC, 4) != 0) {
        return -1;
    }
    room_len = h->inbuf[h->in_off + 4];
    if (room_len == 0 || room_len > SECNET_RELAY_ROOM_MAX) {
        return -1;
    }
    if (auth) {
        if (!r->has_auth) {
            return -1;
        }
        if (h->in_len - h->in_off < 5 + room_len + RELAY_HS_TAG_LEN) {
            return 0;
        }
        {
            uint8_t expected[32];
            if (secnet_hmac_sha256(r->auth_key, r->auth_key_len,
                                   h->inbuf + h->in_off, 5 + room_len,
                                   expected) != SECNET_OK) {
                return -1;
            }
            if (!ct_equal(expected, h->inbuf + h->in_off + 5 + room_len,
                          RELAY_HS_TAG_LEN)) {
                return -1;
            }
        }
        memcpy(h->room, h->inbuf + h->in_off + 5, room_len);
        h->room[room_len] = '\0';
        h->room_len = room_len;
        h->in_off += 5 + room_len + RELAY_HS_TAG_LEN;
        return 1;
    }
    if (r->has_auth) {
        return -1;
    }
    if (h->in_len - h->in_off < 5 + room_len) {
        return 0;
    }
    memcpy(h->room, h->inbuf + h->in_off + 5, room_len);
    h->room[room_len] = '\0';
    h->room_len = room_len;
    h->in_off += 5 + room_len;
    return 1;
}

static void relay_pair_waiting(secnet_relay_t *r) {
    uint32_t i, j;
    for (i = 0; i < r->max_halves; i++) {
        struct secnet_relay_half *a = &r->halves[i];
        if (a->state != SECNET_RELAY_HALF_WAITING) {
            continue;
        }
        for (j = i + 1; j < r->max_halves; j++) {
            struct secnet_relay_half *b = &r->halves[j];
            if (b->state != SECNET_RELAY_HALF_WAITING) {
                continue;
            }
            if (a->room_len == b->room_len &&
                memcmp(a->room, b->room, a->room_len) == 0) {
                a->state = SECNET_RELAY_HALF_PAIRED;
                b->state = SECNET_RELAY_HALF_PAIRED;
                a->peer = (int)j;
                b->peer = (int)i;
                break;
            }
        }
    }
}

static void relay_forward(secnet_relay_t *r, uint32_t i) {
    struct secnet_relay_half *a = &r->halves[i];
    struct secnet_relay_half *b;
    size_t sent = 0;
    secnet_status_t st;

    if (a->state != SECNET_RELAY_HALF_PAIRED || a->peer < 0) {
        return;
    }
    if (a->in_off >= a->in_len) {
        return;
    }
    b = &r->halves[a->peer];
    st = secnet_sock_send_try(b->sock, a->inbuf + a->in_off,
                              a->in_len - a->in_off, &sent);
    a->in_off += sent;
    if (a->in_off >= a->in_len) {
        a->in_off = 0;
        a->in_len = 0;
    }
    if (st != SECNET_OK && st != SECNET_ERR_AGAIN) {
        pair_close(r, i);
    }
}

secnet_status_t secnet_relay_poll(secnet_relay_t *r, uint32_t timeout_ms) {
    uint64_t deadline;
    uint32_t i;

    if (r == NULL || r->magic != SECNET_RELAY_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    deadline = timeout_ms == 0 ? 0 : secnet_now_ms() + timeout_ms;
    for (;;) {
        uint32_t active = 0;
        int did_work = 0;

        relay_accept(r);
        for (i = 0; i < r->max_halves; i++) {
            struct secnet_relay_half *h = &r->halves[i];
            if (h->state == SECNET_RELAY_HALF_EMPTY) {
                continue;
            }
            active++;
            if (h->state != SECNET_RELAY_HALF_PAIRED &&
                h->created_ms != 0 &&
                secnet_now_ms() - h->created_ms > RELAY_HALF_TIMEOUT_MS) {
                half_close(h);
                did_work = 1;
                continue;
            }
            if (h->state == SECNET_RELAY_HALF_HANDSHAKE) {
                int rc = half_read(h);
                if (rc < 0) {
                    half_close(h);
                    did_work = 1;
                    continue;
                }
                if (rc == 0) {
                    continue;
                }
                rc = half_parse_handshake(r, h);
                if (rc < 0) {
                    half_close(h);
                    did_work = 1;
                    continue;
                }
                if (rc == 1) {
                    h->state = SECNET_RELAY_HALF_WAITING;
                    did_work = 1;
                }
                continue;
            }
            if (h->state == SECNET_RELAY_HALF_WAITING ||
                h->state == SECNET_RELAY_HALF_PAIRED) {
                int rc = half_read(h);
                if (rc < 0) {
                    if (h->state == SECNET_RELAY_HALF_PAIRED) {
                        pair_close(r, i);
                    } else {
                        half_close(h);
                    }
                    did_work = 1;
                    continue;
                }
                if (rc > 0) {
                    did_work = 1;
                }
            }
        }
        relay_pair_waiting(r);
        for (i = 0; i < r->max_halves; i++) {
            struct secnet_relay_half *h = &r->halves[i];
            if (h->state == SECNET_RELAY_HALF_PAIRED) {
                size_t before = h->in_off;
                relay_forward(r, i);
                if (h->in_off != before) {
                    did_work = 1;
                }
            }
        }
        if (did_work) {
            /* timeout_ms == 0 is non-blocking: one work pass only.
             * Otherwise stop once the caller's deadline has elapsed. */
            if (deadline == 0 || secnet_now_ms() >= deadline) {
                break;
            }
            continue;
        }
        if (active == 0) {
            uint64_t now = secnet_now_ms();
            if (deadline == 0 || now >= deadline) {
                break;
            }
            {
                secnet_socket_t sock = r->listener;
                int want_write = 0;
                uint32_t wait_ms = (uint32_t)(deadline - now);
                (void)secnet_sock_wait_any(&sock, &want_write, 1, wait_ms);
            }
            continue;
        }
        if (!did_work) {
            if (deadline == 0 || secnet_now_ms() >= deadline) {
                break;
            }
            {
                secnet_socket_t socks[64];
                int want_write[64];
                size_t count = 0;
                uint32_t wait_ms = 10;
                uint64_t now = secnet_now_ms();
                if (now >= deadline) {
                    break;
                }
                socks[count] = r->listener;
                want_write[count] = 0;
                count++;
                for (i = 0; i < r->max_halves && count < 64; i++) {
                    struct secnet_relay_half *h = &r->halves[i];
                    if (h->state != SECNET_RELAY_HALF_EMPTY &&
                        h->sock != SECNET_INVALID_SOCKET) {
                        int wr = 0;
                        if (h->state == SECNET_RELAY_HALF_PAIRED && h->peer >= 0) {
                            struct secnet_relay_half *p = &r->halves[h->peer];
                            if (p->in_off < p->in_len) {
                                wr = 1;
                            }
                        }
                        socks[count] = h->sock;
                        want_write[count] = wr;
                        count++;
                    }
                }
                (void)secnet_sock_wait_any(socks, want_write, count, wait_ms);
            }
        }
    }
    return SECNET_OK;
}

void secnet_relay_stop(secnet_relay_t *r) {
    secnet_relay_destroy_internal(r);
}

secnet_status_t secnet_connection_connect_relay_auth(secnet_context_t *ctx,
                                                     const secnet_endpoint_t *relay_endpoint,
                                                     const char *room,
                                                     const char *auth_secret,
                                                     uint32_t timeout_ms,
                                                     secnet_connection_t **out_conn) {
    uint8_t hs[RELAY_HS_MAX];
    size_t sent = 0;
    size_t room_len;
    size_t hs_len;
    secnet_status_t st;

    if (ctx == NULL || ctx->magic != SECNET_CONTEXT_MAGIC ||
        relay_endpoint == NULL || room == NULL ||
        room[0] == '\0' || auth_secret == NULL ||
        auth_secret[0] == '\0' || out_conn == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    room_len = strlen(room);
    if (room_len > SECNET_RELAY_ROOM_MAX) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    st = secnet_connect(ctx, relay_endpoint, timeout_ms, out_conn);
    if (st != SECNET_OK) {
        return st;
    }
    memcpy(hs, RELAY_HS_AUTH_MAGIC, 4);
    hs[4] = (uint8_t)room_len;
    memcpy(hs + 5, room, room_len);
    if (secnet_hmac_sha256(auth_secret, strlen(auth_secret), hs, 5 + room_len,
                           hs + 5 + room_len) != SECNET_OK) {
        secnet_connection_close(*out_conn);
        *out_conn = NULL;
        return SECNET_ERR_INTERNAL;
    }
    hs_len = 5 + room_len + RELAY_HS_TAG_LEN;
    st = secnet_connection_send(*out_conn, hs, hs_len, timeout_ms, &sent);
    if (st != SECNET_OK) {
        secnet_connection_close(*out_conn);
        *out_conn = NULL;
        return st;
    }
    return SECNET_OK;
}

secnet_status_t secnet_connection_connect_relay(secnet_context_t *ctx,
                                                const secnet_endpoint_t *relay_endpoint,
                                                const char *room,
                                                uint32_t timeout_ms,
                                                secnet_connection_t **out_conn) {
    uint8_t hs[RELAY_HS_MAX];
    size_t sent = 0;
    size_t room_len;
    size_t hs_len;
    secnet_status_t st;

    if (ctx == NULL || ctx->magic != SECNET_CONTEXT_MAGIC ||
        relay_endpoint == NULL || room == NULL ||
        room[0] == '\0' || out_conn == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    room_len = strlen(room);
    if (room_len > SECNET_RELAY_ROOM_MAX) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    st = secnet_connect(ctx, relay_endpoint, timeout_ms, out_conn);
    if (st != SECNET_OK) {
        return st;
    }
    memcpy(hs, RELAY_HS_MAGIC, 4);
    hs[4] = (uint8_t)room_len;
    memcpy(hs + 5, room, room_len);
    hs_len = 5 + room_len;
    st = secnet_connection_send(*out_conn, hs, hs_len, timeout_ms, &sent);
    if (st != SECNET_OK) {
        secnet_connection_close(*out_conn);
        *out_conn = NULL;
        return st;
    }
    return SECNET_OK;
}
