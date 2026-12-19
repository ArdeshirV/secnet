# libsecnet — Cross-Platform Secure Networking Library

Independent C11 networking library (status: **0.1.0, foundation only**).

## Current scope (implemented)
- Public C ABI header: `include/secnet/secnet.h`
- Version/ABI queries and status strings
- Config initialization and validation
- Context create/destroy/start/stop lifecycle
- Event callback registration and lifecycle events
- CMake static + shared library targets and install rules
- Unit test executable registered with CTest

- POSIX non-blocking TCP transport (IPv4/IPv6, connect/listen/accept, partial send/recv, timeouts) and Windows Winsock implementation (Windows NOT_TESTED)
- Generic 8-byte frame header encode/decode with version and 64 MiB hard payload limit (`secnet_frame_encode`/`secnet_frame_decode`)

## Not yet implemented
TLS secure transport, discovery, peer/session management, framed stream/message API, data/file transfer, relay/NAT traversal, asynchronous event loop/thread-safety, macOS/mobile verification. TCP API is synchronous and contexts are not thread-safe. See `ROADMAP.md`.

## Build

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

Sanitizer build:

```sh
cmake -S . -B build-asan -DSECNET_ENABLE_SANITIZERS=ON
cmake --build build-asan
ctest --test-dir build-asan --output-on-failure
```

## API principles
- C ABI with opaque `secnet_context_t`.
- `secnet_config_t` carries `struct_size` and `abi_version` for compatibility.
- All functions validate arguments and return `secnet_status_t`.
- Strings returned by the library are static and owned by the library.
- Callbacks execute synchronously in the calling thread during this stage.
- Destroying a context while running is allowed but callers should `secnet_stop` first.

## License
LGPL-2.1 (see `LICENSE`).
