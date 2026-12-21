#include <secnet/secnet.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Internal helpers exported by the static library for file protocol parsing. */
int secnet_file_filename_safe(const char *name, size_t len);
int secnet_file_hex64_to_bytes(const char *hex, uint8_t out[32]);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char name[300];
    char hex[130];
    uint8_t out[32];

    if (size > sizeof(name)) {
        size = sizeof(name);
    }
    memcpy(name, data, size);
    (void)secnet_file_filename_safe(name, size);

    /* Only feed NUL-safe hex-like inputs to the hex decoder. */
    if (size == 64) {
        memcpy(hex, data, 64);
        hex[64] = '\0';
        (void)secnet_file_hex64_to_bytes(hex, out);
    }
    return 0;
}
