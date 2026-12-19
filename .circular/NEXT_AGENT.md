# NEXT_AGENT.md — Handoff for libsecnet Autonomous Completion

## Project Identity
- **Repository**: `ArdeshirV/secnet`
- **Location**: `/home/asohishn/Documents/Projects/C-C++/Plain C++/secnet`
- **Primary Branch**: `main`
- **Remote**: `origin` → `https://github.com/ArdeshirV/secnet.git`
- **Current Version**: `0.1.0` (UNRELEASED)
- **Latest Verified Commit**: Stage 6 commit (see `git log -1`; parent was `110d4dc`).

## Milestone Status
- **M0 Foundation**: COMPLETE
- **M1 Runtime + Async + Framing**: VERIFIED
- **M2 POSIX TCP**: VERIFIED
- **M3 Framing**: VERIFIED
- **T-007 TLS 1.3**: COMPLETED (Linux loopback-verified, mutual TLS not implemented)
- **Stage 1 Core Stabilization**: COMPLETE
- **Stage 2 Peer/Session**: COMPLETE
- **Stage 3 T-012 Generic Transfer Engine**: COMPLETE (Linux loopback-verified over TLS 1.3)
- **Stage 4 T-013 File Transfer**: COMPLETE (forked TLS sender/receiver, 1024-byte file, overwrite rejection verified)
- **Stage 5 T-014 LAN Discovery**: COMPLETE (IPv4 broadcast SNPD discovery, loopback-verified, TTL/dedupe)
- **Stage 6 T-015 Relay Readiness**: COMPLETE (opaque room-pairing relay preserving end-to-end TLS; STUN/ICE/TURN deferred, DECISIONS.md D-001)

## Current Stage
**Stage 7 — TLS Completion and Security Hardening** (next)

## Active Implementation Task
Stage 7 (TLS hardening):
- Review current TLS code (src/transport/tls.c) for trust-store config, certificate validation, hostname/IP, SNI, shutdown, error mapping, OpenSSL resource cleanup, secure defaults
- Implement mutual TLS optionally (client cert/key config + server-side client cert verification + explicit trust policy) without breaking server-auth-only workflows
- Verify TLS behavior under asynchronous cancellation, timeouts, connection closure
- Document certificate validation policy; add focused test only for new capability

## Files Modified in Stage 6 (committed)
- `include/secnet/secnet.h` — relay API
- `src/core/relay.c` — pairing relay implementation (new)
- `src/core/context.c` — relay cleanup
- `src/internal/secnet_internal.h` — relay structs/list
- `CMakeLists.txt` — relay source + `secnet_relay_tests`
- `tests/unit/test_relay.c` — loopback relay test (new)
- `.circular/DECISIONS.md` — D-001 NAT/relay boundary (new)

## Build Directory / Commands
- **Build**: `build/`
- **Command**: `cmake -S . -B build && cmake --build build`
- **Test Command**: `ctest --test-dir build --output-on-failure`
- **Sanitizers**: `cmake -S . -B build-asan -DSECNET_ENABLE_SANITIZERS=ON && cmake --build build-asan && ctest --test-dir build-asan --output-on-failure`
- **TLS-off**: `cmake -S . -B build-notls -DSECNET_WITH_TLS=OFF && cmake --build build-notls && ctest --test-dir build-notls --output-on-failure`

## Dependencies
- **OpenSSL**: 3.5.5 (system, via `find_package(OpenSSL 3.0 REQUIRED)`)
- **CMake**: 4.2.3
- **GCC**: 15.2.0

## Last Successful Build / Test
- **Main Build**: PASS; CTest 10/10 PASS (adds relay_tests)
- **ASan/UBSan**: PASS 10/10, no leaks
- **TLS-off Build**: PASS 6/6 (transfer/file tests excluded when TLS off)

## Known Failures / Limitations
- Windows: NOT TESTED (socket_windows.c exists but not compiled/verified)
- macOS / Android / iOS: NOT TESTED
- Real LAN/Internet networking: NOT TESTED
- Mutual TLS: NOT IMPLEMENTED
- Thread-safety contract: NOT ESTABLISHED (tests fork separate processes, not threads)
- TSan: NOT TESTED
- Transfer: no loss/duplicate/resume recovery yet; synchronous ACK-per-chunk requires concurrent sender/receiver (as a receiver process/thread), documented behavior
- File transfer: blocking API; no integrity hash; resume works only via pre-existing .part; path traversal rejection implemented
- LAN discovery: IPv4 broadcast only; no IPv6/multicast; not authenticated (by design)
- Relay: opaque room-pairing relay only; unauthenticated room matching; STUN/ICE/TURN deferred (D-001); real WAN not verified

## Decisions Already Made
1. TLS 1.3 only (min=max=TLS1_3_VERSION) via OpenSSL 3.x
2. Certificate verification enabled by default; no insecure bypass mode
3. `max_queued_bytes` default = 4 MiB, validated non-zero
4. `secnet_connection_close` invalidates handle before callbacks (fixes UAF)
5. TLS attached existing Connection; async ops use existing op queue
6. Windows socket stub present but NOT_TESTED
7. Test certificates generated on-demand in build dir (keys not committed)
8. Peer/Session/Transfer registries are doubly-linked lists in Context
9. Cleanup order: transfers → connections → sessions → peers → listeners
10. Peer destroy force-cleans connection reference
11. Transfer protocol: existing frame header; DATA flag 0x01 payload `[seq:u32be][data]`, ACK flag 0x02 payload `[seq:u32be]`; sender waits for ACK per chunk; max chunk 1 MiB; max total 64 GiB
12. `secnet_session_destroy` allowed in any state except ESTABLISHING
13. File protocol flags META 0x03, RESUME 0x04, DATA 0x05, FIN 0x06, ERR 0x07; relative offsets are absolute file offsets; receiver writes `<dest>.part` then renames; never overwrites; filename must have no path separators
14. Discovery uses IPv4 UDP broadcast on configurable port, message "SNPD" ver+flags+service_port+name; discovery is NOT authentication
15. Relay forwards opaque bytes between two halves paired by room id after "SNRL"+len+room handshake; TLS stays end-to-end; no plaintext access

## Decisions Open
1. Thread-safety model (single-threaded Context vs per-Connection locks)
2. Mutual TLS implementation approach
3. File integrity hash (deferred)
4. Relay/NAT integration boundary (established protocols vs custom relay)
5. Async vs blocking file/discovery APIs

## Next Exact Implementation Action
Begin Stage 7: review src/transport/tls.c + public TLS config; add optional client certificate (mTLS) fields and server verify policy, default remains server-auth; add targeted test; verify timeout/cancel/close behavior.

## Next Exact Verification Command
```bash
cmake --build build && ctest --test-dir build --output-on-failure
```

## Next Git Operation
After Stage 7 verification: update `.circular/*`, `git add -A && git commit -m "Stage 7: TLS Completion and Security Hardening" && git push origin main`, then verify `git log origin/main -1`.

## Unfinished/Uncommitted Changes
None after Stage 6 commit (working tree clean). Check `git status` first if resuming.
