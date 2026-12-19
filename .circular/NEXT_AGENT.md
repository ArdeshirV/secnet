# NEXT_AGENT.md — Handoff for libsecnet Autonomous Completion

## Project Identity
- **Repository**: `ArdeshirV/secnet`
- **Location**: `/home/asohishn/Documents/Projects/C-C++/Plain C++/secnet`
- **Primary Branch**: `main`
- **Remote**: `origin` → `https://github.com/ArdeshirV/secnet.git`
- **Current Version**: `0.1.0` (UNRELEASED)
- **Latest Verified Commit**: `e21578e` (Add TLS 1.3 transport via OpenSSL 3)

## Milestone Status
- **M0 Foundation**: COMPLETE
- **M1 Runtime + Async + Framing**: VERIFIED
- **M2 POSIX TCP**: VERIFIED
- **M3 Framing**: VERIFIED
- **T-007 TLS 1.3**: COMPLETED (Linux loopback-verified, mutual TLS not implemented)

## Current Stage
**Stage 1 — Core Stabilization and Runtime Integrity** (in progress)

## Active Implementation Task
Inspect and correct any critical defects in:
- Context creation/destruction
- Connection creation/destruction
- Handle validation
- Registry lifecycle
- Socket ownership
- Partial I/O
- Operation queue lifecycle
- Timeout handling
- Cancellation
- Callback execution
- Reentrancy
- Resource cleanup
- TLS object ownership
- TLS shutdown
- Error propagation
- Bounded queue behavior
- Connection limits

## Files Modified (Current Working Tree)
- None (clean working tree after commit `e21578e`)

## Build Directory
- **Build**: `build/`
- **Command**: `cmake -S . -B build && cmake --build build`
- **Test Command**: `ctest --test-dir build --output-on-failure`

## Dependencies
- **OpenSSL**: 3.5.5 (system, via `find_package(OpenSSL 3.0 REQUIRED)`)
- **CMake**: 4.2.3
- **GCC**: 15.2.0

## Last Successful Build
- **Main Build**: PASS (4/4 tests: core_unit, tcp_integration, async_framing, tls_integration)
- **ASan/UBSan**: PASS (4/4 tests, no leaks)
- **TLS-off Build**: PASS (3/3 tests)

## Known Failures / Limitations
- Windows: NOT TESTED (socket_windows.c exists but not compiled/verified)
- macOS: NOT TESTED
- Android: NOT TESTED
- iOS: NOT TESTED
- Real LAN/Internet networking: NOT TESTED
- Mutual TLS: NOT IMPLEMENTED
- Thread-safety contract: NOT ESTABLISHED
- TSan: NOT TESTED
- Performance/resource measurements: NOT AVAILABLE

## Decisions Already Made
1. TLS 1.3 only (min=max=TLS1_3_VERSION) via OpenSSL 3.x
2. Certificate verification enabled by default; no insecure bypass mode
3. `max_queued_bytes` default = 4 MiB, validated non-zero
4. `secnet_connection_close` invalidates handle before callbacks (fixes UAF)
5. TLS attached to existing Connection; async ops use existing op queue
6. Windows socket stub present but NOT_TESTED
7. Test certificates generated on-demand in build dir (keys not committed)

## Decisions Open
1. Thread-safety model (single-threaded Context? per-Connection locks?)
2. Mutual TLS implementation approach
3. Peer/Session architecture details
4. Transfer engine protocol design
5. File transfer storage model

## Next Exact Implementation Action
Begin Stage 1: Deep inspection of `src/core/context.c`, `src/transport/connection.c`, `src/transport/tls.c`, `src/internal/secnet_internal.h` to identify and fix any P0 critical defects (use-after-free, resource leaks, invalid handle behavior, incorrect cryptographic verification, broken cancellation, data loss, deadlocks, unbounded memory growth).

## Next Exact Verification Command
```bash
cmake --build build && ctest --test-dir build --output-on-failure
```

## Next Git Operation
After Stage 1 fixes (if any): `git add -A && git commit -m "Stage 1: Core stabilization fixes" && git push origin main`

## Unfinished/Uncommitted Changes
None — working tree clean at commit `e21578e`.
