# NEXT_AGENT.md — Handoff for libsecnet Autonomous Completion

## Project Identity
- **Repository**: `ArdeshirV/secnet`
- **Location**: `/home/asohishn/Documents/Projects/C-C++/Plain C++/secnet`
- **Primary Branch**: `main`
- **Remote**: `origin` → `https://github.com/ArdeshirV/secnet.git`
- **Current Version**: `0.1.0` (UNRELEASED)
- **Latest Verified Commit**: Stage 7 commit (see `git log -1`; parent was `a402bc4`).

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
- **Stage 7 TLS Hardening**: COMPLETE (optional mTLS, client certs, require_client_cert, SHA-256 fingerprint extraction + pinning)

## Current Stage
**Stage 8 — Cross-Platform Portability** (next)

## Active Implementation Task
Stage 8 (cross-platform portability):
- Audit platform-specific code (socket_posix.c, socket_windows.c, TLS, UDP/relay, file ops)
- Fix obvious Windows/macOS portability issues (headers, types, functions, SOCKET/int conversions, inet_ntop sizes, rename/stat)
- Use available cross-compilers/runners if present (e.g., mingw, clang) to compile-check; update platform verification matrix honestly (CONFIGURED/BUILT/TESTED/FUNCTIONALLY VERIFIED/NOT VERIFIED)
- Do NOT claim support for platforms not actually built/tested
- Record findings in docs/PLATFORM_SUPPORT.md (create if absent) and .circular/STATE.md

## Files Modified in Stage 7 (committed)
- `include/secnet/secnet.h` — secnet_tls_config_t require_client_cert/pinned_fingerprint; secnet_connection_tls_peer_fingerprint
- `src/transport/tls.c` — mTLS config, fingerprint capture/pin enforcement, stub
- `src/internal/secnet_tls_internal.h` — fingerprint prototype
- `src/transport/connection.c` — fingerprint wrapper
- `tests/certs/gen_certs.sh` — client cert generation
- `CMakeLists.txt` — mtls test target
- `tests/unit/test_mtls.c` — mTLS/fingerprint tests (new)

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
- **Main Build**: PASS; CTest 11/11 PASS (adds mtls_tests)
- **ASan/UBSan**: PASS 11/11, no leaks
- **TLS-off Build**: PASS 6/6 (transfer/file/mtls tests excluded when TLS off)

## Known Failures / Limitations
- Windows: NOT TESTED (socket_windows.c exists but not compiled/verified)
- macOS / Android / iOS: NOT TESTED
- Real LAN/Internet networking: NOT TESTED
- Mutual TLS: IMPLEMENTED optional (client certs + server require_client_cert + fingerprint pinning), loopback-verified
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
16. mTLS: client cert_key optional in client mode; server require_client_cert=1 requires CA and sets SSL_VERIFY_FAIL_IF_NO_PEER_CERT; fingerprint = lowercase hex SHA-256 of peer leaf cert; pin mismatch -> SECNET_ERR_AUTH

## Decisions Open
1. Thread-safety model (single-threaded Context vs per-Connection locks)
2. Mutual TLS implementation approach
3. File integrity hash (deferred)
4. Relay/NAT integration boundary (established protocols vs custom relay)
5. Async vs blocking file/discovery APIs

## Next Exact Implementation Action
Begin Stage 8: audit portability, attempt cross-compile checks with available toolchains, fix real portability defects, document platform verification status.

## Next Exact Verification Command
```bash
cmake --build build && ctest --test-dir build --output-on-failure
```

## Next Git Operation
After Stage 8 verification: update `.circular/*`, `git add -A && git commit -m "Stage 8: Cross-Platform Portability" && git push origin main`, then verify `git log origin/main -1`.

## Unfinished/Uncommitted Changes
None after Stage 7 commit (working tree clean). Check `git status` first if resuming.
