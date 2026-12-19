# NEXT_AGENT.md — Handoff for libsecnet Autonomous Completion

## Project Identity
- **Repository**: `ArdeshirV/secnet`
- **Location**: `/home/asohishn/Documents/Projects/C-C++/Plain C++/secnet`
- **Primary Branch**: `main`
- **Remote**: `origin` → `https://github.com/ArdeshirV/secnet.git`
- **Current Version**: `0.1.0` (UNRELEASED)
- **Latest Verified Commit**: Stage 3 commit (see `git log -1`; parent was `298d968`).

## Milestone Status
- **M0 Foundation**: COMPLETE
- **M1 Runtime + Async + Framing**: VERIFIED
- **M2 POSIX TCP**: VERIFIED
- **M3 Framing**: VERIFIED
- **T-007 TLS 1.3**: COMPLETED (Linux loopback-verified, mutual TLS not implemented)
- **Stage 1 Core Stabilization**: COMPLETE
- **Stage 2 Peer/Session**: COMPLETE
- **Stage 3 T-012 Generic Transfer Engine**: COMPLETE (Linux loopback-verified over TLS 1.3)

## Current Stage
**Stage 4 — T-013 File Transfer** (next)

## Active Implementation Task
Implement file transfer over the Stage 3 transfer engine:
- File metadata message (name, size) and chunked data transfer
- Caller-provided destination directory; strict filename sanitization (reject path separators, `..`), no silent overwrite, configurable size limit
- Bounded buffering, progress reporting, cancellation
- Partial writes/disk-full handling; temporary file handling and resume support
- Integrity verification and duplicate chunk handling
- Small integration test (forked sender/receiver) verifying content and safety rejections

## Files Modified in Stage 3 (committed)
- `include/secnet/secnet.h` — transfer public API
- `src/core/transfer.c` — transfer engine implementation (new)
- `src/core/peer.c` — transfer registry, session establish callback fix, restored `secnet_session_close`
- `src/core/context.c` — transfers cleanup, debug removal
- `src/internal/secnet_internal.h` — transfer struct, session callback fields, context transfers list
- `CMakeLists.txt` — transfer source + `secnet_transfer_tests` (guarded by SECNET_WITH_TLS)
- `tests/unit/test_transfer.c` — forked TLS end-to-end transfer test (new)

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
- **Main Build**: PASS; CTest 7/7 PASS (core_unit, tcp_integration, async_framing, tls_integration, cleanup_tests, peer_session_tests, transfer_tests)
- **ASan/UBSan**: PASS 7/7, no leaks
- **TLS-off Build**: PASS 4/4 (transfer_tests excluded when TLS off)

## Known Failures / Limitations
- Windows: NOT TESTED (socket_windows.c exists but not compiled/verified)
- macOS / Android / iOS: NOT TESTED
- Real LAN/Internet networking: NOT TESTED
- Mutual TLS: NOT IMPLEMENTED
- Thread-safety contract: NOT ESTABLISHED (tests fork separate processes, not threads)
- TSan: NOT TESTED
- Transfer: no loss/duplicate/resume recovery yet; synchronous ACK-per-chunk requires concurrent sender/receiver (as a receiver process/thread), documented behavior
- File transfer, LAN discovery, NAT/relay: NOT IMPLEMENTED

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

## Decisions Open
1. Thread-safety model (single-threaded Context vs per-Connection locks)
2. Mutual TLS implementation approach
3. File transfer resume/integrity format
4. LAN discovery protocol/port
5. Relay/NAT integration boundary

## Next Exact Implementation Action
Begin Stage 4: design file-transfer metadata/control messages consistent with the transfer framing (e.g. new frame flags or transfer message type), add `secnet_file_*` public API, implement safe destination path handling, and add a focused integration test.

## Next Exact Verification Command
```bash
cmake --build build && ctest --test-dir build --output-on-failure
```

## Next Git Operation
After Stage 4 verification: update `.circular/*`, `git add -A && git commit -m "Stage 4: File Transfer" && git push origin main`, then verify `git log origin/main -1`.

## Unfinished/Uncommitted Changes
None after Stage 3 commit (working tree clean). Check `git status` first if resuming.
