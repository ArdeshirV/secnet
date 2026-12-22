#define _POSIX_C_SOURCE 200809L
#include "secnet/secnet.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Internal helpers exported from the static library. */
int secnet_file_filename_safe(const char *name, size_t len);
int secnet_file_hex64_to_bytes(const char *hex, uint8_t out[32]);
int secnet_stun_parse_response(const uint8_t *msg, size_t n,
                               const uint8_t expected_txid[12],
                               secnet_stun_result_t *out);

static uint32_t rng_state = 0x12345678u;

static uint32_t rnd(void) {
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 17;
    rng_state ^= rng_state << 5;
    return rng_state;
}

int main(void) {
    uint8_t buf[128];
    uint8_t out[128];

    /* Frame decoder + re-encoder sweep. */
    for (int iter = 0; iter < 20000; iter++) {
        size_t len = (size_t)(rnd() % sizeof(buf));
        secnet_frame_header_t hdr;
        size_t consumed = 0;
        size_t out_len = 0;
        for (size_t i = 0; i < len; i++) {
            buf[i] = (uint8_t)(rnd() & 0xffu);
        }
        /* Bias some inputs to valid-looking headers with wild lengths. */
        if (len >= 8 && (iter & 1)) {
            buf[0] = 1;
            buf[1] = (uint8_t)(rnd() & 0xffu);
            buf[2] = 1;
            buf[3] = 0;
            if ((iter & 3) == 0) {
                buf[4] = (uint8_t)(rnd() & 0x7fu);
                buf[5] = 0; buf[6] = 0; buf[7] = 0;
            }
        }
        if (secnet_frame_decode(buf, len, &hdr, &consumed) == SECNET_OK) {
            secnet_frame_header_t h2 = hdr;
            (void)secnet_frame_encode(&h2, out, 0, &out_len);
            (void)secnet_frame_encode(&h2, out, 7, &out_len);
            (void)secnet_frame_encode(&h2, out, sizeof(out), &out_len);
        }
    }

    /* Filename validator sweep: every byte value in every position. */
    for (int iter = 0; iter < 20000; iter++) {
        char name[64];
        size_t len = (size_t)(rnd() % 40u);
        for (size_t i = 0; i < len; i++) {
            name[i] = (char)(rnd() & 0xffu);
        }
        (void)secnet_file_filename_safe(name, len);
    }
    {
        char all[256];
        for (int i = 0; i < 256; i++) {
            all[i] = (char)(unsigned char)i;
        }
        for (size_t len = 0; len <= 255; len++) {
            for (size_t off = 0; off < 256; off++) {
                char tmp[255];
                for (size_t i = 0; i < len; i++) {
                    tmp[i] = all[(off + i) & 0xffu];
                }
                (void)secnet_file_filename_safe(tmp, len);
            }
        }
    }

    /* SHA-256 hex decoder sweep. */
    for (int iter = 0; iter < 5000; iter++) {
        char hex[65];
        uint8_t raw[32];
        for (int i = 0; i < 64; i++) {
            hex[i] = (char)(rnd() & 0x7fu);
        }
        hex[64] = '\0';
        (void)secnet_file_hex64_to_bytes(hex, raw);
    }
    {
        char valid[65];
        uint8_t raw[32];
        for (int i = 0; i < 64; i++) {
            valid[i] = "0123456789abcdef"[i & 15];
        }
        valid[64] = '\0';
        assert(secnet_file_hex64_to_bytes(valid, raw) == 0);
        assert(secnet_file_hex64_to_bytes("zz", raw) != 0);
    }

    /* STUN response parser sweep: structured pseudo-random messages plus
     * biased valid headers with wild attribute lengths. */
    for (int iter = 0; iter < 20000; iter++) {
        uint8_t msg[256];
        secnet_stun_result_t out;
        size_t len = (size_t)(rnd() % sizeof(msg));
        uint8_t txid[12];
        for (size_t i = 0; i < len; i++) {
            msg[i] = (uint8_t)(rnd() & 0xffu);
        }
        for (int i = 0; i < 12; i++) txid[i] = (uint8_t)(rnd() & 0xffu);
        if (len >= 20 && (iter & 1)) {
            uint16_t atype = (rnd() & 3u) == 0 ? 0x0020u :
                             (rnd() & 1u) ? 0x0001u : 0x802Cu;
            msg[0] = 0x01;
            msg[1] = (rnd() & 3u) == 0 ? 0x11 : 0x01;
            msg[2] = 0;
            msg[3] = (uint8_t)(4 + (rnd() % 32u));
            msg[4] = 0x21; msg[5] = 0x12; msg[6] = 0xA4; msg[7] = 0x42;
            memcpy(msg + 8, txid, 12);
            msg[20] = (uint8_t)(atype >> 8);
            msg[21] = (uint8_t)atype;
            msg[22] = (uint8_t)((rnd() & 0x3fu));
            msg[23] = (uint8_t)(rnd() & 0x7fu);
            if (len >= 24) {
                msg[24] = 0;
                msg[25] = (uint8_t)(rnd() & 3u);
            }
        }
        memset(&out, 0, sizeof(out));
        out.struct_size = sizeof(out);
        out.abi_version = SECNET_ABI_VERSION;
        (void)secnet_stun_parse_response(msg, len,
                                         (iter & 2) ? txid : NULL, &out);
    }

    /* Status-string lookup sweep. */
    for (int i = -5; i < 40; i++) {
        const char *s = secnet_status_string((secnet_status_t)i);
        assert(s != NULL && s[0] != '\0');
    }

    printf("Bounded parser fuzz sweep OK\n");
    return 0;
}
