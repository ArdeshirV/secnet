#include "internal/secnet_frame.h"
#include "internal/secnet_frame_internal.h"
#include "internal/secnet_socket.h"

#include <string.h>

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

secnet_status_t secnet_frame_encode(const secnet_frame_header_t *hdr,
                                    uint8_t *out, size_t cap, size_t *out_len) {
    if (hdr == NULL || out == NULL || out_len == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (hdr->payload_len > SECNET_FRAME_MAX_PAYLOAD_HARD) {
        return SECNET_ERR_LIMIT;
    }
    if (cap < SECNET_FRAME_HEADER_SIZE) {
        return SECNET_ERR_LIMIT;
    }
    out[0] = SECNET_FRAME_VERSION;
    out[1] = hdr->flags;
    out[2] = hdr->version;
    out[3] = 0;
    put_u32_be(out + 4, hdr->payload_len);
    *out_len = SECNET_FRAME_HEADER_SIZE;
    return SECNET_OK;
}

secnet_status_t secnet_frame_decode(const uint8_t *buf, size_t len,
                                    secnet_frame_header_t *hdr,
                                    size_t *consumed) {
    uint32_t payload_len;
    if (buf == NULL || hdr == NULL || consumed == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (len < SECNET_FRAME_HEADER_SIZE) {
        return SECNET_ERR_AGAIN;
    }
    if (buf[0] != SECNET_FRAME_VERSION) {
        return SECNET_ERR_UNSUPPORTED;
    }
    payload_len = get_u32_be(buf + 4);
    if (payload_len > SECNET_FRAME_MAX_PAYLOAD_HARD) {
        return SECNET_ERR_LIMIT;
    }
    hdr->version = buf[2];
    hdr->flags = buf[1];
    hdr->payload_len = payload_len;
    *consumed = SECNET_FRAME_HEADER_SIZE;
    return SECNET_OK;
}
