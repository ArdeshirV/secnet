#include <secnet/secnet.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Internal parser exported from the library (hidden in shared builds). */
int secnet_stun_parse_response(const uint8_t *msg, size_t n,
                               const uint8_t expected_txid[12],
                               secnet_stun_result_t *out);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    secnet_stun_result_t out;
    uint8_t txid[12];
    if (size > 2048) {
        return 0;
    }
    memset(&out, 0, sizeof(out));
    out.struct_size = sizeof(out);
    out.abi_version = SECNET_ABI_VERSION;
    memset(txid, 0x5A, sizeof(txid));
    (void)secnet_stun_parse_response(data, size, txid, &out);
    (void)secnet_stun_parse_response(data, size, NULL, &out);
    return 0;
}
