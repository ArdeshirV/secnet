# Tests

## Environment
- Linux, GCC 15.2.0, CMake 4.2.3, date 2026-12-19.

## T0-1 Clean build + unit test
- Command: `cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug && cmake --build build && ctest --test-dir build --output-on-failure`
- Result: PASS. Static libsecnet.a, shared libsecnet.so, secnet_unit_tests built with `-Wall -Wextra -Wpedantic -Werror`; 1/1 test `core_unit` passed. Exit 0.

## T0-2 Sanitizer build + test
- Command: `cmake -S . -B build-asan -DSECNET_ENABLE_SANITIZERS=ON && cmake --build build-asan && ctest --test-dir build-asan --output-on-failure`
- Result: PASS after correcting CMake so ASan/UBSan flags are applied to both `secnet_objects` and the test target (initial run only instrumented the test executable). Exit 0.

## T0-3 Install check
- Command: `cmake --install build --prefix /tmp/kilo/secnet-install`
- Result: PASS. Installed libsecnet.a, libsecnet.so(.0/.0.1.0), include/secnet/secnet.h, cmake export files.

## Not tested
Windows/macOS/mobile; network operations (none implemented); threads/concurrency; shared library runtime load test.

## T0-4 TCP transport + framing (2026-12-19)
- Command: `cmake --build build && ctest --test-dir build --output-on-failure`
- Result: PASS 2/2 (core_unit, tcp_integration).
- ASan/UBSan build: PASS 2/2.
- Coverage: unit/small payload echo across forked processes, 1 MiB stream over multiple recv, accept timeout, refused connect, invalid hostname, peer close detection, recv timeout, framing encode/decode invalid/truncated/oversized/bad-version.
- Limitations: POSIX only executed; Windows socket_windows.c NOT compiled/tested. API is synchronous (not async event loop yet). No connection registry/limits enforcement yet.


## T0-5 M1 Runtime + Async + Framing (2026-12-19)
- Command: cmake --build build && ctest --test-dir build --output-on-failure
- Result: PASS 3/3 (core_unit, tcp_integration, async_framing).
- ASan/UBSan: PASS 3/3.
- Coverage: framing partial/headers/multiple/oversize; async backpressure/timeout/reentrancy/shutdown/cancel; connection limits.
- Verified: Linux GCC 15.2.0, -Werror, sanitizers clean.
- NOT_TESTED: Windows/macOS/Android/iOS; TLS; multi-threaded access; concurrent stress.
