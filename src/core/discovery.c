#include "internal/secnet_internal.h"
#include "internal/secnet_socket.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DISC_MAGIC "SNPD"
#define DISC_VERSION 1u
#define DISC_MAX_MSG 128u

static void disc_register(secnet_context_t *ctx, secnet_discovery_t *d) {
    d->prev = NULL;
    d->next = ctx->discoveries;
    if (ctx->discoveries != NULL) {
        ctx->discoveries->prev = d;
    }
    ctx->discoveries = d;
}

static void disc_unregister(secnet_discovery_t *d) {
    secnet_context_t *ctx = d->ctx;
    if (ctx == NULL) {
        return;
    }
    if (d->prev != NULL) {
        d->prev->next = d->next;
    } else {
        ctx->discoveries = d->next;
    }
    if (d->next != NULL) {
        d->next->prev = d->prev;
    }
    d->prev = NULL;
    d->next = NULL;
}

void secnet_discovery_destroy(secnet_discovery_t *d) {
    if (d == NULL || d->magic != SECNET_DISCOVERY_MAGIC) {
        return;
    }
    disc_unregister(d);
    secnet_sock_close(d->sock);
    if (d->sock6 != SECNET_INVALID_SOCKET) {
        secnet_sock_close(d->sock6);
    }
    d->magic = 0;
    free(d);
}

void secnet_discovery_config_init(secnet_discovery_config_t *config) {
    if (config == NULL) {
        return;
    }
    memset(config, 0, sizeof(*config));
    config->struct_size = sizeof(*config);
    config->abi_version = SECNET_ABI_VERSION;
    config->discovery_port = SECNET_DISCOVERY_DEFAULT_PORT;
    config->service_port = SECNET_DISCOVERY_DEFAULT_PORT;
    config->announce_interval_ms = SECNET_DISCOVERY_DEFAULT_INTERVAL_MS;
    config->peer_ttl_ms = SECNET_DISCOVERY_DEFAULT_TTL_MS;
    config->enable_broadcast = 1;
}

secnet_status_t secnet_discovery_start(secnet_context_t *ctx,
                                       const secnet_discovery_config_t *config,
                                       secnet_discovery_cb callback,
                                       void *user_data,
                                       secnet_discovery_t **out_discovery) {
    secnet_discovery_t *d;
    secnet_socket_t sock = SECNET_INVALID_SOCKET;
    secnet_status_t st;

    if (ctx == NULL || ctx->magic != SECNET_CONTEXT_MAGIC ||
        config == NULL || out_discovery == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (config->struct_size != sizeof(*config) ||
        config->abi_version != SECNET_ABI_VERSION) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (ctx->state != SECNET_STATE_RUNNING) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (config->discovery_port == 0 || config->service_port == 0) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (config->announce_interval_ms == 0 || config->peer_ttl_ms == 0) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (config->peer_id == NULL || config->peer_id[0] == '\0' ||
        strlen(config->peer_id) >= SECNET_PEER_ID_MAX) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    st = secnet_sock_udp_open(config->discovery_port, &sock);
    if (st != SECNET_OK) {
        return st;
    }
    d = (secnet_discovery_t *)calloc(1, sizeof(*d));
    if (d == NULL) {
        secnet_sock_close(sock);
        return SECNET_ERR_NOMEM;
    }
    d->magic = SECNET_DISCOVERY_MAGIC;
    d->ctx = ctx;
    d->sock = sock;
    {
        secnet_socket_t sock6 = SECNET_INVALID_SOCKET;
        if (secnet_sock_udp6_open(config->discovery_port, &sock6) == SECNET_OK) {
            d->sock6 = sock6;
        } else {
            d->sock6 = SECNET_INVALID_SOCKET;
        }
    }
    snprintf(d->local_peer_id, sizeof(d->local_peer_id), "%s", config->peer_id);
    d->discovery_port = config->discovery_port;
    d->service_port = config->service_port;
    d->announce_interval_ms = config->announce_interval_ms;
    d->peer_ttl_ms = config->peer_ttl_ms;
    d->enable_broadcast = config->enable_broadcast;
    d->callback = callback;
    d->user_data = user_data;
    d->next_announce_ms = 0;
    disc_register(ctx, d);
    *out_discovery = d;
    return SECNET_OK;
}

secnet_status_t secnet_discovery_announce(secnet_discovery_t *d) {
    uint8_t msg[DISC_MAX_MSG];
    size_t name_len;
    size_t len;

    if (d == NULL || d->magic != SECNET_DISCOVERY_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    name_len = strlen(d->local_peer_id);
    if (name_len == 0 || name_len > 255) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    memcpy(msg, DISC_MAGIC, 4);
    msg[4] = DISC_VERSION;
    msg[5] = d->enable_broadcast ? 1u : 0u;
    msg[6] = (uint8_t)((d->service_port >> 8) & 0xFF);
    msg[7] = (uint8_t)(d->service_port & 0xFF);
    msg[8] = (uint8_t)name_len;
    memcpy(msg + 9, d->local_peer_id, name_len);
    len = 9 + name_len;
    d->next_announce_ms = secnet_now_ms() + d->announce_interval_ms;
    if (!d->enable_broadcast) {
        return SECNET_OK;
    }
    {
        secnet_status_t st4 = secnet_sock_udp_send(d->sock, "255.255.255.255",
                                                    d->discovery_port, msg, len);
        secnet_status_t st6 = SECNET_ERR_UNSUPPORTED;
        if (d->sock6 != SECNET_INVALID_SOCKET) {
            /* Same-host loopback plus link-local all-nodes multicast. */
            st6 = secnet_sock_udp6_send(d->sock6, "::1", d->discovery_port, msg, len);
            if (st6 == SECNET_OK) {
                (void)secnet_sock_udp6_send(d->sock6, "ff02::1", d->discovery_port, msg, len);
            }
        }
        if (st4 == SECNET_OK || st6 == SECNET_OK) {
            return SECNET_OK;
        }
        return st4 != SECNET_ERR_UNSUPPORTED ? st4 : SECNET_OK;
    }
}

static void expire_peers(secnet_discovery_t *d, uint64_t now) {
    size_t i = 0;
    while (i < d->peer_count) {
        if (now > d->peer_seen_ms[i] &&
            now - d->peer_seen_ms[i] > d->peer_ttl_ms) {
            d->peers[i] = d->peers[d->peer_count - 1];
            d->peer_seen_ms[i] = d->peer_seen_ms[d->peer_count - 1];
            d->peer_count--;
        } else {
            i++;
        }
    }
}

static void discovery_parse_packet(secnet_discovery_t *d, const uint8_t *buf,
                                   size_t len, const char *from_ip, uint64_t now) {
    if (len < 9 || memcmp(buf, DISC_MAGIC, 4) != 0 || buf[4] != DISC_VERSION) {
        return;
    }
    if (buf[5] != 0 && buf[5] != 1) {
        return;
    }
    {
        uint16_t service_port = (uint16_t)(((uint16_t)buf[6] << 8) | buf[7]);
        size_t name_len = buf[8];
        char peer_id[SECNET_PEER_ID_MAX];
        size_t i;
        size_t slot;
        int is_new;

        if (service_port == 0 || name_len == 0 ||
            name_len >= SECNET_PEER_ID_MAX || len != 9 + name_len) {
            return;
        }
        memcpy(peer_id, buf + 9, name_len);
        peer_id[name_len] = '\0';
        if (memchr(peer_id, '\0', name_len) != NULL) {
            return;
        }
        if (strcmp(peer_id, d->local_peer_id) == 0) {
            return;
        }
        slot = d->peer_count;
        for (i = 0; i < d->peer_count; i++) {
            if (strcmp(d->peers[i].peer_id, peer_id) == 0) {
                slot = i;
                break;
            }
        }
        is_new = (slot == d->peer_count);
        if (is_new) {
            if (d->peer_count >= SECNET_DISCOVERY_MAX_PEERS) {
                return;
            }
            d->peer_count++;
        }
        snprintf(d->peers[slot].peer_id, sizeof(d->peers[slot].peer_id), "%s",
                 peer_id);
        snprintf(d->peers[slot].endpoint.host,
                 sizeof(d->peers[slot].endpoint.host), "%s", from_ip);
        d->peers[slot].endpoint.port = service_port;
        d->peers[slot].last_seen_ms = now;
        d->peer_seen_ms[slot] = now;
        if (d->callback != NULL) {
            d->callback(d->user_data, &d->peers[slot], is_new);
        }
    }
}

secnet_status_t secnet_discovery_poll(secnet_discovery_t *d, uint32_t timeout_ms) {
    uint8_t buf[DISC_MAX_MSG];
    char from_ip[64];
    uint16_t from_port = 0;
    size_t len = 0;
    secnet_status_t st;
    uint64_t now;
    int got = 0;

    if (d == NULL || d->magic != SECNET_DISCOVERY_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    now = secnet_now_ms();
    if (now >= d->next_announce_ms) {
        (void)secnet_discovery_announce(d);
    } else if (timeout_ms > 0) {
        uint64_t due = d->next_announce_ms - now;
        if (due < timeout_ms) {
            timeout_ms = (uint32_t)due;
        }
    }
    if (timeout_ms > 0 && d->sock6 != SECNET_INVALID_SOCKET) {
        secnet_socket_t socks[2];
        int ww[2] = {0, 0};
        int rc;
        socks[0] = d->sock;
        socks[1] = d->sock6;
        rc = secnet_sock_wait_any(socks, ww, 2, timeout_ms);
        if (rc == 0) {
            timeout_ms = 0;
        } else if (rc == 2) {
            /* IPv6 socket ready: try it first, then fall back to IPv4. */
            st = secnet_sock_udp6_recv(d->sock6, buf, sizeof(buf), 0,
                                       from_ip, sizeof(from_ip), &from_port, &len);
            if (st == SECNET_OK) {
                got = 1;
            } else {
                timeout_ms = 0;
            }
        } else {
            timeout_ms = 0;
        }
    }
    if (!got) {
        st = secnet_sock_udp_recv(d->sock, buf, sizeof(buf), timeout_ms,
                                  from_ip, sizeof(from_ip), &from_port, &len);
        if (st == SECNET_OK) {
            got = 1;
        } else if (d->sock6 != SECNET_INVALID_SOCKET &&
                   (st == SECNET_ERR_TIMEOUT || timeout_ms == 0)) {
            st = secnet_sock_udp6_recv(d->sock6, buf, sizeof(buf), 0,
                                       from_ip, sizeof(from_ip), &from_port, &len);
            if (st == SECNET_OK) {
                got = 1;
            }
        }
    }
    now = secnet_now_ms();
    expire_peers(d, now);
    if (got) {
        discovery_parse_packet(d, buf, len, from_ip, now);
    }
    return SECNET_OK;
}

secnet_status_t secnet_discovery_get_peers(const secnet_discovery_t *d,
                                            secnet_discovered_peer_t *out_peers,
                                            size_t cap, size_t *out_count) {
    size_t i;
    size_t n = 0;
    uint64_t now;

    if (d == NULL || d->magic != SECNET_DISCOVERY_MAGIC || out_count == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (cap > 0 && out_peers == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    now = secnet_now_ms();
    for (i = 0; i < d->peer_count && n < cap; i++) {
        if (now > d->peer_seen_ms[i] &&
            now - d->peer_seen_ms[i] > d->peer_ttl_ms) {
            continue;
        }
        out_peers[n++] = d->peers[i];
    }
    *out_count = n;
    return SECNET_OK;
}

void secnet_discovery_stop(secnet_discovery_t *d) {
    secnet_discovery_destroy(d);
}
