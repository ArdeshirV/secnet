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
**Stage 2 — T-009 Peer Identity and Session Management** (in progress)

## Active Implementation Task
Implement Peer and Session architecture:
- Peer identity representation
- Peer lifecycle (creation, association, disconnection, reconnection)
- Session creation, establishment, state, termination
- Peer-Session-Connection relationships
- Authentication state binding to Peer
- Threading/callback contract documentation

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
Begin Stage 2: Design and implement Peer/Session types in `include/secnet/secnet.h` and `src/internal/secnet_internal.h`. Add Peer registry to Context, Session registry, and API for peer/session lifecycle. Define authentication boundary. Implement minimal peer/session integration tests.

## Next Exact Verification Command
```bash
cmake --build build && ctest --test-dir build --output-on-failure
```

## Next Git Operation
After Stage 2 implementation: `git add -A && git commit -m "Stage 2: Peer Identity and Session Management" && git push origin main`

## Unfinished/Uncommitted Changes
None — working tree clean at commit `169e13e`.
