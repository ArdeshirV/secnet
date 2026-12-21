#include <secnet/secnet.h>

#include <cassert>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <vector>

int main() {
    secnet_config_t cfg;
    secnet_context_t *ctx = nullptr;
    secnet_config_init(&cfg);
    assert(secnet_create(&cfg, &ctx) == SECNET_OK);
    assert(secnet_start(ctx) == SECNET_OK);
    assert(std::strcmp(secnet_version(), SECNET_VERSION_STRING) == 0);
    assert(secnet_abi_version() == 2);

    /* C++ type-safety / enum and struct usage across the C ABI. */
    secnet_file_config_t fc;
    secnet_file_config_init(&fc);
    fc.role = SECNET_FILE_RECEIVER;
    fc.path = "/tmp";
    fc.chunk_size = SECNET_FILE_DEFAULT_CHUNK;
    fc.max_size = SECNET_FILE_DEFAULT_MAX_SIZE;
    assert(fc.abi_version == SECNET_ABI_VERSION);

    std::vector<uint8_t> frame(64);
    secnet_frame_header_t hdr{};
    hdr.version = 1;
    hdr.flags = 0x03;
    hdr.payload_len = 0;
    size_t out_len = 0;
    assert(secnet_frame_encode(&hdr, frame.data(), frame.size(), &out_len) == SECNET_OK);
    assert(out_len == 8);

    secnet_file_async_state_t st = secnet_file_async_state_of(nullptr);
    assert(st == SECNET_FILE_ASYNC_FAILED);

    secnet_stop(ctx);
    secnet_destroy(ctx);
    std::printf("external C++ consumer OK\n");
    return 0;
}
