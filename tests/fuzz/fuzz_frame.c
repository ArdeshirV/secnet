#include <secnet/secnet.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    secnet_frame_header_t hdr;
    size_t consumed = 0;
    uint8_t out[64];
    size_t out_len = 0;

    if (size > 1024) {
        return 0;
    }
    if (secnet_frame_decode(data, size, &hdr, &consumed) == SECNET_OK) {
        if (hdr.payload_len <= 32) {
            secnet_frame_header_t h2 = hdr;
            (void)secnet_frame_encode(&h2, out, sizeof(out), &out_len);
        }
    }
    /* Arbitrary byte strings must never crash status_string. */
    (void)secnet_status_string((secnet_status_t)(size % 32));
    return 0;
}
