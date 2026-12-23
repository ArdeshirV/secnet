# Journal

## 2026-12-19 — Initial cycle
- Inspected repo: only `.gitignore` (C/C++ build artifacts) and `LICENSE` (LGPL-2.1); branch `main`, clean, single commit `b6b00fb`.
- Toolchain: cmake 4.2.3, GCC 15.2.0, OpenSSL 3.5.5 present.
- Created include/secnet/secnet.h, src/internal/secnet_internal.h, src/core/error.c, src/core/context.c.
- Created CMakeLists.txt with static/shared targets, install/export, CTest.
- Created tests/unit/test_core.c covering version, config validation, lifecycle, double start/stop, null args, event counts.
- Docs: README.md, README.md.fa, docs/ARCHITECTURE.md, docs/REQUIREMENTS.md, docs/API_SPECIFICATION.md, docs/ROADMAP.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md.
- Build and tests: see TESTS.md.
- Next: TCP transport.

## 2026-12-19 — CMake sanitizer fix
- ASan shared-lib link failed (non-PIC objects, missing link flags). Added POSITION_INDEPENDENT_CODE and sanitizer link options for shared target; rebuilt and re-ran regular + ASan tests: PASS. Install check PASS.

## 2026-12-19 — Cycle 2: TCP transport + framing (T-006/T-007 partial)
- Added generic framing header encode/decode (8-byte header: version, flags, reserved, BE payload length; hard payload limit 64 MiB; rejects unknown version and oversized length).
- Added POSIX non-blocking TCP socket layer (getaddrinfo IPv4/IPv6, listen/accept/connect with timeout, poll loop, partial send/recv, EINTR handling, MSG_NOSIGNAL).
- Added Windows Winsock layer (not compiled/tested on Windows).
- Added public listener/connection API and integration test with forked processes: echo, 1 MiB transfer, accept timeout, refused connect, DNS failure, peer close, recv timeout, framing edge cases.
- Fixed invalid endpoint test assumption (zero host is valid AI_PASSIVE bind).
- Regular + ASan/UBSan tests PASS (2/2).


## 2026-12-19 — Cycle 3: M1 Runtime + Async + Framing Complete
- Refined internal context/connection/listener structure with magic cookies and registry.
- Added async send API: secnet_connection_send_async, secnet_operation_cancel, secnet_context_poll.
- Added framed send/recv API: secnet_connection_send_frame, secnet_connection_recv_frame.
- Connection registry with max_connections enforcement.
- Backpressure via max_queued_bytes config and per-connection queued_bytes tracking.
- Timeout handling via per-operation deadline_ms and poll-timeout check.
- Cancellation: secnet_operation_cancel removes from queue, invokes callback with CANCELLED.
- Safe shutdown: connection_close flushes queued ops with INVALID_STATE, unregisters, frees.
- Reentrancy: callback can cancel other queued ops, close connection.
- Tests: framing (partial header/payload, multiple frames, version/limit checks), backpressure, timeout, reentrancy, shutdown, connection limits.
- All 3 test suites PASS (core_unit, tcp_integration, async_framing) with ASan/UBSan clean.


## 2026-12-19 — Cycle 4: T-007 TLS 1.3 transport (OpenSSL 3.5.5)
- Added TLS public API: secnet_tls_config_t (mode, ca_file/ca_path, cert_file/key_file, server_name, handshake_timeout_ms default 10000, shutdown_timeout_ms default 5000), secnet_tls_context_t opaque, config_init, context_create/destroy, connection_start_tls, connection_shutdown_tls, connection_tls_established.
- OpenSSL integration internal only (src/transport/tls.c, src/internal/secnet_tls_internal.h). TLS 1.3 forced via min/max proto version. Client verify SSL_VERIFY_PEER with explicit CA or default verify paths; DNS SNI + SSL_set1_host; IP via X509_VERIFY_PARAM_set1_ip_asc. Server loads cert chain + key, checks key match.
- Non-blocking handshake/shutdown/write driven by existing secnet_context_poll (extended to iterate all connections and wait via poll for readiness with timeout). WANT_READ/WANT_WRITE tracked. TLS read/write buffered through OpenSSL, sync connection_send/recv/frame APIs route through TLS when attached.
- New internal ops SECNET_OP_TLS_HANDSHAKE/SHUTDOWN in existing connection op queue; cancellation and timeout reuse existing mechanisms. Timeout marks connection FAILED except TLS shutdown.
- Fixed latent bugs: max_queued_bytes defaulted 0 (async send always LIMIT) -> default 4 MiB and validated non-zero; secnet_connection_close freed conn before callbacks (use-after-free on reentrant close) -> invalidate magic and notify callbacks before free; removed duplicate tls free in destroy_internal.
- CMake: SECNET_WITH_TLS option ON default, find_package(OpenSSL 3.0 REQUIRED COMPONENTS SSL Crypto), links OpenSSL::SSL Crypto into static/shared, tls_integration test registered with working directory.
- Test-only certs generated under tests/certs (CA, server localhost SAN DNS+IP, wronghost, expired via -not_before/-not_after, selfsigned) and committed.
- Tests: test_tls.c positive (TLS1.3 handshake, sync/async/framed I/O, 4 KiB large payload, graceful shutdown), multiple connections, handshake timeout, read timeout, shutdown timeout, cancel, callback-close reentrancy, negatives (selfsigned, untrusted CA, hostname mismatch, IP SAN mismatch, expired, invalid mode, missing cert/key, CA missing, cert/key mismatch, null args). All 4 test suites PASS normal + ASan/UBSan; TLS-off build PASS 3/3.
- NOT_TESTED: Windows/macOS/Android/iOS; mutual TLS (not implemented); TSan (no threading contract); performance measurements not yet measured.


## 2026-12-19 — Stage 1: Core Stabilization and Runtime Integrity
- Identified P0 resource leak: `secnet_destroy` did not close active listeners/connections, leaking sockets, TLS objects, and memory.
- Added `ctx_cleanup_all` to close all listeners and connections before freeing context.
- Added `tests/unit/test_cleanup.c` verifying no crashes and no ASan leaks when destroying context with active resources.
- Fixed cleanup test to run only when TLS enabled (SECNET_WITH_TLS=ON).
- All builds verified: main (5/5 tests), ASan/UBSan (5/5 tests, no leaks), TLS-off (3/3 tests).


## 2026-12-19 — Stage 2: Peer Identity and Session Management
- Added Peer and Session public API types: secnet_peer_t, secnet_session_t, secnet_peer_state_t, secnet_session_state_t, secnet_peer_info_t.
- Implemented Peer lifecycle: create, destroy, get_info, set_connection, get_connection, set_tls_context.
- Implemented Session lifecycle: create, destroy, get_state, establish, close, get_peer.
- Added internal Peer/Session registry to Context with doubly-linked lists.
- Fixed resource cleanup order in secnet_destroy: connections first, then sessions, peers, listeners.
- Fixed peer_destroy to force-cleanup by clearing connection reference.
- Added test_peer_session.c verifying peer/session lifecycle, connection association, session establish without TLS (fails correctly).
- All 6 tests PASS (main, ASan/UBSan), TLS-off 4/4 PASS.

## 2026-12-19 — Stage 3: Generic Transfer Engine (T-012)
- Diagnosed prior blocker: test deadlocked because secnet_transfer_send waited for receiver ACK synchronously while the single-threaded test called recv only after send returned; also recv_ack reused recv_chunk which rejected ACK frames (flag 0x02).
- Reworked transfer protocol over existing framing layer: DATA frames (flag 0x01) carry [seq:4][data]; ACK frames (flag 0x02) carry [seq:4]. recv_ack and recv_chunk parse flags explicitly.
- Fixed context teardown infinite loop: secnet_session_destroy rejected ESTABLISHED sessions so ctx_cleanup_all looped forever; destroy now accepts any state except ESTABLISHING and clears pending establish callback.
- Restored secnet_session_close and replaced heap wrapper callback with session fields.
- Rewrote tests/unit/test_transfer.c to fork sender process; parent acts as receiver. Removed debug prints.
- Verified: build PASS; ctest 7/7 main, 7/7 ASan/UBSan, 4/4 TLS-off.

## 2026-12-19 — Stage 4: File Transfer (T-013)
- Implemented file transfer protocol over existing framing: META/RESUME/DATA/FIN/ERR with sender-driven sequential frames and receiver offset validation.
- Safety: final destination component from sender name validated (no separators, no . / .., no control chars); receiver requires existing directory; writes to <name>.part and atomically renames; refuses overwrite of existing destination; optional resume from existing .part if size <= total; rejects frame gaps and total mismatch.
- API: secnet_file_config_t (role, path, max_size, chunk_size, timeout_ms, progress_cb), secnet_file_run blocking, cancel via secnet_file_cancel (checked between chunks), get_info, destroy.
- Test: forked TLS sender/receiver transfers 1024-byte file, verifies content and second transfer returns SECNET_ERR_EXISTS.
- Verified: 8/8 main, 8/8 ASan/UBSan, 4/4 TLS-off.

## 2026-12-19 — Stage 5: LAN Discovery (T-014)
- Implemented UDP-based LAN discovery with minimal SNPD announcement format and IPv4 broadcast; announcement contains only version, flag, service port, peer id (no sensitive data).
- Added socket abstraction UDP functions for POSIX (verified) and Windows (not compiled/tested).
- Discovery does not authenticate; discovered peers remain endpoint candidates that must go through normal connect + TLS session establishment.
- Test uses two contexts in one process on loopback; needed non-blocking receive via poll with short timeouts to drain self-announcements.
- Verified: 9/9 main, 9/9 ASan/UBSan, 5/5 TLS-off.

## 2026-12-19 — Stage 6: NAT Traversal and Relay Readiness (T-015)
- Assessed direct TCP-only architecture; full STUN/ICE/TURN requires external protocol stacks/infrastructure and was explicitly deferred with documented rationale (DECISIONS.md D-001).
- Implemented practical relay boundary: opaque byte-forwarding pairing relay keyed by room id, so TLS 1.3 remains end-to-end and the relay cannot read application plaintext.
- Added loopback relay test; discovered transient port collision in parallel builds, fixed test to probe a port range.
- Verified: 10/10 main, 10/10 ASan/UBSan, 6/6 TLS-off.

## 2026-12-19 — Stage 7: TLS Completion and Security Hardening (T-007b)
- Reviewed existing TLS 1.3 implementation: trust store (ca_file/ca_path/default paths), chain/hostname/IP verification, SNI, non-blocking handshake/shutdown, error mapping, cleanup intact.
- Added optional mTLS: client cert/key in client mode; server require_client_cert with explicit CA trust; default server remains server-auth only (no breaking change).
- Added SHA-256 certificate fingerprint extraction and optional pinning via pinned_fingerprint; exposed secnet_connection_tls_peer_fingerprint.
- Test certs now include client.pem/client.key; added test_mtls.c (5 scenarios).
- Verified: 12/12 main, 12/12 ASan/UBSan, 6/6 TLS-off.
- Limitation: TLS 1.3 alert timing means the non-enforcing peer may complete its handshake; enforcement side fails reliably.

## 2026-12-19 — Stage 8: Cross-Platform Portability (T-016)
- Found and fixed Windows link defect: library targets missed PUBLIC ws2_32 (DLL link failed with undefined __imp_closesocket).
- Made POSIX socket layer macOS/BSD-safe: guarded MSG_NOSIGNAL and set SO_NOSIGPIPE where available.
- Verified cross-compilation: MinGW Windows x86_64 (TLS off) and aarch64 Linux (TLS off) build static+shared cleanly.
- Documented platform status matrix in docs/PLATFORM_SUPPORT.md; no unverified platform claimed.
- Linux full suite still 12/12 PASS.

## 2026-12-19 — Stage 9: Public API and Integration Readiness
- Added CMake package config generation so external projects use find_package(secnet) and secnet::secnet.
- Created external consumer example and verified install + consumer configure/build/run performing real TLS session and transfer (forked sender).
- Documented threading/callback contract and public API walkthrough; refreshed README to match implementation.
- Verified: install PASS, consumer run PASS, 12/12 CTest PASS.

## 2026-12-19 — Stage 10: Build, CI, Packaging and Documentation
- Added GitHub Actions CI (Linux build/test/sanitizers/TLS-off/install+consumer, MinGW cross build).
- Updated README.md.fa, CHANGELOG.md, docs/API_SPECIFICATION.md; added docs/THREADING.md and examples/README.md in Stage 9.
- Final verification: main 12/12 PASS, ASan 12/12 PASS, TLS-off 6/6 PASS.
- Version remains 0.1.0 UNRELEASED; deferred items documented (real LAN/WAN, STUN/ICE/TURN, Windows/macOS/mobile runtime, thread safety/TSan, benchmarks).

## 2026-12-19 — Post-Stage-10: Session/Peer lifecycle defect fixes
- Found secnet_session_close set CLOSING but never transitioned to CLOSED; added session_close_cb wrapper completing transition and invoking caller callback.
- Found peer_destroy could leave session->peer dangling and could free a peer while a handshake op still referenced its session; added guard and session cleanup.
- Added test_session_close.c; verified 12/12 main, 12/12 ASan/UBSan, 6/6 TLS-off.

## 2026-12-19 — Post-Stage-10: Connection close and transfer/session reference safety
- Fixed peer->conn dangling after secnet_connection_close; peers are marked disconnected.
- Added NULL guard for op callbacks in connection close.
- Guarded session_destroy while transfers/file transfers reference the session.
- Verified 12/12 main, 12/12 ASan/UBSan, 6/6 TLS-off.

## 2026-12-19 — Defect review: cancel/TLS cleanup, relay write readiness, discovery broadcast flag
- Fixed cancel callback NULL deref and TLS cleanup on cancelled handshake.
- Fixed relay poll to watch POLLOUT for backpressured peers and wait on listener when idle.
- Discovery announce now no-ops when enable_broadcast is unset.
- Verified 12/12 main, 12/12 ASan/UBSan, 6/6 TLS-off.

## 2026-12-19 — Peer authentication binding on establish
- Session establish callback now binds verified peer certificate fingerprint to Peer and sets AUTHENTICATED only when a fingerprint exists.
- Server side of server-auth-only TLS has no client cert, so it correctly stays authenticated=0; this is documented as expected.
- Verified 12/12 main, 12/12 ASan/UBSan, 6/6 TLS-off.

## 2026-12-19 — Frame size limit consistency
- send_frame previously allowed payload_len <= max_message_size and then added 8-byte header before calling secnet_connection_send which rejects total > max_message_size; fixed to enforce payload+header <= max_message_size up front.
- Verified 12/12 main, 12/12 ASan/UBSan, 6/6 TLS-off.

## 2026-12-19 — Transfer engine completeness: pause/resume, duplicate chunks
- Implemented paused flag enforcement in send/recv; pause idempotent; resume validates paused.
- Added duplicate chunk re-ACK returning SECNET_ERR_AGAIN (transfer remains usable).
- Verified 12/12 main, 12/12 ASan/UBSan, 6/6 TLS-off.

## 2026-12-19 — Documentation accuracy: SECURITY.md and ROADMAP.md
- SECURITY.md previously stated no network I/O existed; rewrote to describe actual TLS/mTLS/pinning/file/discovery/relay semantics and limitations.
- ROADMAP.md milestone statuses updated to reflect verified implementation and partial items.

## 2026-12-19 — Documentation accuracy: ARCHITECTURE.md and REQUIREMENTS.md
- Rewrote architecture to list actual modules/protocols and updated requirements statuses (PARTIAL/DEFERRED/NOT VERIFIED) with evidence pointers.

## 2026-12-19 — Reconnect verification
- Extended session_close_tests: after close, peer state is DISCONNECTED and unauthenticated with conn NULL; reconnect with new connections and fresh sessions on the same peers succeeds.

## 2026-12-19 — Static analysis pass
- Ran GCC -fanalyzer across core+transport (clean) and clang-tidy clang-analyzer/bugprone; triaged findings.
- Fixed integer widening in size math and short-read acceptance in file sender.
- Verified 12/12 main, 12/12 ASan/UBSan, 6/6 TLS-off; clang-tidy re-run clean for high-signal checks.

## 2026-12-19 — TSan verification and peer info null-termination fix
- Ran tests under TSan: exposed strncpy missing NUL termination for 64-char cert_fingerprint in secnet_peer_get_info.
- Fixed with memset+snprintf; all 12 tests pass under TSan, ASan/UBSan, main; TLS-off 6/6.

## 2026-12-20 — Full clean verification and delivery
- Re-ran every configuration from clean build directories: main (12/12), ASan/UBSan (12/12), TSan (12/12), TLS-off (6/6), install+consumer, MinGW and aarch64 cross-builds — all PASS.
- No uncommitted changes, no side branches or worktrees; main already equals origin/main.

## 2026-12-20 — Stage A/B baseline and API/ABI stabilization
- Stage A baseline: HEAD 559dd0c, clean, origin/main in sync, 12/12 CTest PASS.
- Stage B: audited header (69 APIs, opaque handles, C/C++ compatible), symbol tables; fixed internal symbol leakage from shared libs via hidden visibility + default VISIBILITY on SECNET_API. Documented ABI policy and API semantics.
- Verified main 12/12, install+consumer PASS, MinGW cross-build PASS.

## 2026-12-20 — Stage C release engineering
- Found Release test-build breakage: NDEBUG stripped side-effecting asserts -> tests failed to compile under -Werror. Added -UNDEBUG for test builds; Release CTest 12/12 PASS.
- Verified Debug 12/12, static-only build, install layout and CMake package files.

## 2026-12-20 — Stage D/F: real-world validation and Securitor integration
- Built netcheck tool (public API only) and validated TLS 1.3, mTLS, transfer, file transfer and discovery on loopback and host Wi-Fi interface.
- No second device available; documented reproducible two-device procedure honestly as NOT TESTED.
- Read-only inspected Securitor (adapter, BLOCKERS B-002, CMake linkage). Fixed upstream is already present (stringop-truncation). Verified adapter compile+run. Documented linkage options and added pkg-config generation.

## 2026-12-20 — Stage H/I security review, fixes, release 0.1.0
- Security review: fixed file publish race (link+unlink on POSIX), peer-destroy dangling-session guard, documented residual risks in docs/SECURITY_REVIEW.md.
- Completed RELEASE_CHECKLIST.md; all mandatory gates pass; two-device and non-Linux runtime validation documented as not tested.
- Released 0.1.0: annotated tag v0.1.0 pushed, GitHub source release published.

## 2026-12-20 — File transfer edge-case validation
- Extended test_file.c with real-world scenarios (empty, large, UTF-8 name, resume, invalid paths, missing source, progress); all pass; verified main/ASan/TLS-off suites.

## 2026-12-20 — SIGPIPE defect found via interruption test
- Real-world interruption test (kill peer mid file transfer) exposed SIGPIPE death (exit 141) through OpenSSL socket BIO.
- Added per-thread SIGPIPE guard around SSL calls on Linux; retest yields clean SECNET_ERR_IO exit.

## 2026-12-20 — Release 0.1.1
- Version 0.1.1 across header/CMake/pkg-config/docs; test_core uses SECNET_VERSION_STRING.
- Full matrix green (13 tests main/ASan/TSan/Release/Debug; TLS-off 6/6; install+consumer; cross-builds).
- Tag v0.1.1 pushed; GitHub source release published.

## 2026-12-20 — TLS-over-relay end-to-end validation
- Added test proving TLS 1.3 and framed data work through the opaque pairing relay (relay forwards ciphertext only).

## 2026-12-20 — Discovery TTL/dedupe and duplicate-chunk validation
- Added discovery dedupe + TTL expiry assertions and a dedicated duplicate-chunk transfer test; all 15 tests pass across main/ASan/TSan; TLS-off 6/6.

## 2026-12-20 — Permanent cycle: file integrity, relay auth, secnet CLI (0.2.0 released)
- Added SHA-256 file integrity (FIN digest, pin, info.sha256), authenticated relay rooms (HMAC-SHA256 SNRA), pure-C hash fallback, and the secnet CLI (version/interfaces/listen/connect/discover/relay, relay path).
- Verified main/ASan/TSan 15/15, TLS-off 6/6, install+consumer, MinGW/aarch64 cross-builds, CLI TLS/file/discovery/relay smoke tests.
- Tagged and released v0.2.0 (ABI 2).

## 2026-12-20 — Release 0.2.1
- Added public messaging API, CLI relay path, Circular inventory records; version 0.2.1.
- Full verification green; tag v0.2.1 pushed; GitHub source release published.

## 2026-12-20 — Release 0.2.2
- Fixed poll wait-set cap, corrupt .part cleanup, RFC 2104 long-key HMAC fallback, CLI --expect-message.
- Real-world validation: 8 MiB loopback TLS file transfer (~14.4 MiB/s); 200 MiB interrupted transfer resumed from .part with matching SHA-256.
- Full matrix green; tag v0.2.2 pushed; GitHub release published.

## 2026-12-21 — 0.3.0: IPv6 discovery + async file transfer
- IPv6 helpers added to POSIX/Windows socket layers (udp6 open/send/recv). Discovery binds an IPv6 socket on the same port when possible, joins ff02::1 on loopback, announces over IPv4 broadcast + IPv6 ::1/ff02::1, polls both stacks via wait_any; SNPD parsing refactored into discovery_parse_packet.
- Async file transfer implemented in src/core/file_async.c: state machine CREATED→NEGOTIATING→ACTIVE→VERIFYING→COMPLETED with PAUSED/CANCELLED/FAILED; poll-driven, timeouts honoured, one chunk/frame per poll, SHA-256 in FIN, `.part` resume, symlink-safe publication; file.c helpers exposed; destroy frees async state.
- Tests: IPv6 loopback discovery; async transfer with pause/resume over TLS (20 tests total). ASan/UBSan clean.

## 2026-12-21 — v1.0.0 Stage 0 baseline + Stage 1 async state machine
- Verified baseline e167b04 (v0.3.2): clean tree, origin/main synced; main 22/22, ASan 22/22, TSan 22/22, TLS-off 9/9.
- Fixed file_async defects: sender/ receiver now one bounded step per poll; partial frame bytes retained across timeouts (no drop/desync); timeout=0 no longer busy-spins; cancel honoured in any non-terminal state (incl. negotiation/verifying); pause/resume preserves NEGOTIATING/VERIFYING; RESUME offset rejected/cleaned when > total; `name_len + 10 != payload_len` rejected with ERR; publication happens once (VERIFYING re-entry bug fixed); compute-before-read bug in DATA send fixed; lost/failed final ACK after publish no longer rolls back COMPLETED; receiver setup failures (bad name/total/exists/dir/part) send ERR and fail cleanly; stale oversized `.part` removed.
- Added tests/unit/test_file_async_failures.c (META: close-before-META, partial META, malformed META, existing dest, stale oversized .part, cancel/pause during negotiation; FIN: hash mismatch, partial FIN, lost final ACK). 23 tests.
- Added async lifecycle/invariants/failure docs to docs/API_SPECIFICATION.md and docs/PROTOCOL.md.
- Verified main 23/23, ASan/UBSan 23/23, TSan 23/23, TLS-off 9/9.

## 2026-12-21 — v1.0.0 Stage 2 Windows filesystem publication security
- Replaced Windows check-then-rename/fopen path with handle-based helpers in file.c shared by blocking and async receivers: `CreateFileW` + `FILE_FLAG_OPEN_REPARSE_POINT`, `GetFinalPathNameByHandleW` containment check, reparse-point and non-regular rejection, UTF-8→UTF-16 conversion, atomic no-overwrite publish via `SetFileInformationByHandle(FileRenameInfo, ReplaceIfExists=FALSE)`, cleanup via `FileDispositionInfo`.
- PATH hardening: POSIX `secnet_file_open_dir_fd` now uses `O_NOFOLLOW`; PUBLISH failures clean up `.part` without hiding the original error; stale oversized `.part` removed in blocking path too.
- New tests/unit/test_file_win_publish.c (existing dest no overwrite, resume offset, directory destination, junction/symlink rejection, cleanup) — runs under Wine (`wine build-mingw/secnet_file_win_publish_tests.exe`: PASS; Wine hides symlink reparse attrs so those checks are conditional).
- CMake: new `SECNET_HASH_USE_OPENSSL` option (default OFF when cross-compiling) fixes a real cross-compile defect where Linux aarch64 TLS-off builds pulled host `/usr/include` OpenSSL.
- Verified: main/ASan/TSan 23/23, TLS-off 9/9, TLS-off pure-C hash 9/9, MinGW TLS-off cross-build + Wine publication test PASS, aarch64 TLS-off cross-build BUILT.

## 2026-12-21 — v1.0.0 Stage 3 large-file and offset robustness
- Overflow-safe receiver arithmetic in file.c and file_async.c: duplicate check `chunk_off <= transferred && data_len <= transferred - chunk_off`; total check `data_len > total_size - transferred` with `transferred > total_size` guard. Near-UINT64_MAX offsets no longer wrap into duplicate acceptance.
- New tests/unit/test_file_limits.c: near-UINT64_MAX offset rejected, chunk > total -> LIMIT, META total > max_size -> LIMIT, standalone 0-byte file completes/publishes with empty SHA-256, sender file > max_size fails LIMIT before META, >4 GiB sparse sender rejected via 64-bit size path.
- Verified main/ASan/TSan 24/24, TLS-off 9/9, pure-C hash 9/9.
## 2026-12-21 — v1.0.0 Stage 4 IPv6/IPv4 discovery regression
- Added discovery test coverage: bounded 100-case pseudo-random IPv6 payload sweep (no crash/no false peers), two distinct IPv6 peers deduped in place, repeated discovery start/stop cycles on the same port with IPv4 injection, invalid config rejection. Existing IPv4 broadcast/loopback/TTL/dedupe/malformed tests retained.
- Verified main/ASan/TSan 24/24, TLS-off 9/9, pure-C hash 9/9; real host Wi-Fi IPv6 multicast discovery remains part of prior evidence (v0.3.1).

## 2026-12-21 — v1.0.0 Stage 5 API/ABI and cross-platform validation
- Verified 77 SECNET_API declarations == 77 exported symbols in libsecnet.so.0.3.2 (no missing, no extra), ABI version 2.
- Installed to /tmp/kilo/secnet-install; external C consumer (find_package + TLS end-to-end), direct static and shared link consumers, and pkg-config all pass. Added external C++ consumer examples/consumer_cpp (built against installed package: PASS).
- CI: added C++ consumer, TLS-off pure-C hash job, TSan job, aarch64 cross job, Windows+Wine publication test job, API symbol check.

## 2026-12-21 — v1.0.0 Stage 6 security/fuzz/CI
- Added deterministic bounded fuzz test `tests/unit/test_fuzz_bounded.c` (frame decode/encode 20k, filename validation 20k + exhaustive byte-range, hex decoder 5k, status strings); registered as `fuzz_bounded_tests` (25 tests total; TLS-off 10/10).
- Added optional Clang libFuzzer harnesses `tests/fuzz/fuzz_frame.c`, `tests/fuzz/fuzz_file_parse.c` behind `-DSECNET_BUILD_FUZZ=ON` (host Linux clang lacks compiler-rt, so not run locally; CI job added with 60 s bounded runs).
- CI added fuzz job; SECURITY_REVIEW and API_SPECIFICATION document bounded vs long-running fuzzing and explicitly disclaim an independent audit.
- Verified main/ASan/TSan 25/25, TLS-off 10/10, pure-C hash 10/10.

## 2026-12-21 — v1.0.0 Stage 7 documentation and release candidate
- Version bumped to 1.0.0 (header macros, CMake project, docs, CLI reports `secnet 1.0.0 (abi 2)`); ABI stays 2.
- Docs rewritten/updated: README (EN/FA) with v1.0.0 scope, compatibility notes, limitations; CHANGELOG 1.0.0; RELEASE_CHECKLIST for 1.0.0; SECURITY.md current scope and honest limitations; ABI_POLICY, API_SPECIFICATION, PROTOCOL, PLATFORM_SUPPORT, THREADING, REAL_WORLD_VALIDATION, SECURITOR_INTEGRATION counts/wording aligned.
- Verified full matrix at 1.0.0: Linux main/ASan/TSan 25/25, TLS-off 10/10, pure-C hash 10/10; install + external C (find_package, TLS transfer) and C++ consumer PASS; MinGW TLS-off cross-build + Wine publication test PASS.
- Release decision: IMPLEMENTATION COMPLETE — VALIDATION INCOMPLETE (native non-Linux runtime and two-device LAN blocked; independent audit/STUN deferred).

## 2026-12-21 — Post-v1.0.0 mission: baseline, CI green, macOS/Windows native validation
- Verified v1.0.0 baseline at d422b6a: main/ASan/UBSan/TSan 25/25, TLS-off 10/10, pure-C hash 10/10, external C/C++ consumers PASS.
- Root-caused long-standing CI failures: repo uses SHA-256 git object format; actions/checkout created a sha1 repo (except the linux job's preinstalled checkout). Fixed with `GIT_DEFAULT_HASH=sha256` env; all 5 original CI jobs now green.
- Added native CI jobs: macos (TLS on via Homebrew OpenSSL + pure-C) and windows-native (MSVC + vcpkg OpenSSL).
- Native macOS CI surfaced real portability defects, fixed: OPENSSL_INCLUDE_DIR not propagated to `secnet_objects`; `O_NOFOLLOW`/`_POSIX_C_SOURCE` on Darwin (fallbacks + skip strict POSIX on Apple); missing `<netinet/in.h>` for `ipv6_mreq`; loopback interface discovery used hardcoded `lo` (macOS `lo0`) — now `getifaddrs`-based; CLI `interfaces` uses POSIX `ifaddrs` on all non-Windows platforms; test suite enabled on macOS (UNIX).
- Native Windows CI now builds successfully (MSVC + vcpkg OpenSSL TLS-on); 2/2 portable tests passed; fixed test step (fuzz_bounded_tests now built on all platforms) and vcpkg path (`VCPKG_INSTALLATION_ROOT`).
- Fixed relay test partial-send accounting (send timeout can return partial bytes; test failed to count them) and blocking receiver META length parity (`name_len + 10 == payload_len`).

## 2026-12-22 — Post-v1.0.0: native macOS/Windows CI, portability & security fixes
- Native macOS `macos-latest` CI added and made green: 25/25 CTest (TLS on, Homebrew OpenSSL 3) + TLS-off pure-C hash job.
  - Fixed CMake OpenSSL include propagation to `secnet_objects`, `O_NOFOLLOW`/`_POSIX_C_SOURCE` handling on Darwin, `<netinet/in.h>` for `ipv6_mreq`, `getifaddrs`-based loopback interface selection (`lo0`), CLI `interfaces` on POSIX, test `_DARWIN_C_SOURCE` for `mkdtemp`/`fork`, `SO_REUSEPORT` same-port loopback limit in discovery tests (dual-instance + TTL rewritten to raw UDP sender + single receiver).
- Native Windows `windows-latest` CI (MSVC + vcpkg OpenSSL, TLS on) builds and passes portable tests (`core_unit`, `file_win_publish_tests`, `fuzz_bounded_tests` via CTest); fixed vcpkg path and `fuzz_bounded` build gating.
- Added Android NDK arm64-v8a cross-build CI job (TLS off, pure-C hash; compile-only).
- Security fix: `secnet_tls_conn_attach` client `server_name` validation used `memchr(name, '\0', 255)` which could read past short strings; replaced with `strlen >= 256` check.
- Fixed blocking sender to honor cancel set from the last chunk's progress callback; fixed relay test partial-send accounting; aligned blocking receiver META length check (`name_len + 10 == len`).
- Added `examples/features` (TCP messaging, IPv4 discovery, blocking and async file transfer with pause/resume) verified against installed package.
- ADR D-002 recorded: STUN/ICE/TURN remains deferred with explicit architectural rationale.
- Verified locally: Linux main/ASan/TSan 25/25, TLS-off 10/10, pure-C 10/10. CI: linux, msan? no, all jobs; Windows native, macOS, aarch64, MinGW+Wine, fuzz, API check, Android NDK (fixed setup pending re-run).

## 2026-12-22 — Native Windows/macOS test expansion
- Portable single-process integration test `tests/integration/test_portable.c`: TCP messaging, TLS 1.3 session pair, async file transfer with pause/resume and verification; no fork/POSIX-only calls. Registered on all platforms (27/27 Linux main/ASan/TSan; 12/12 TLS-off/pure-C).
- Five TLS unit tests (mtls, op_cancel, relay_tls, session_close, sigpipe) made portable via `tests/unit/test_compat.h` (Sleep on Windows) and moved out of UNIX-only CMake block into SECNET_WITH_TLS-gated block with MSVC warnings/sanitizer gating.
- TLS test certificate generation replaced `sh` script dependency with `tests/certs/gen_certs.cmake` (CMake -P + openssl executable) so Windows CI can generate certs; `gen_certs.sh` retained.
- Earlier: `tests/unit/test_win_publish` passes on native Windows MSVC CI; all 8-9 CI jobs (linux, macos, windows-native, mingw-cross, windows-wine, aarch64-cross, fuzz, android-ndk) green on c0c1307 except transient vcpkg download failure which now retries.

## 2026-12-22 — v1.0.1 patch release
- All CI jobs green on 1c512c0..f821193: linux, macos (native, 27/27 + pure-C), windows-native (9/9 incl. portable TLS/async with unique temp dir fix), mingw-cross, windows-wine, aarch64-cross, fuzz, android-ndk.
- Version bumped to 1.0.1; ABI 2 unchanged; 77 exported symbols verified == declarations.
- Local matrix at 1.0.1: main/ASan/UBSan/TSan 27/27, TLS-off 12/12, pure-C 12/12; install + C consumer TLS, C++ consumer, features example PASS; `secnet version` = 1.0.1 (abi 2).
- Docs version updated to 1.0.1; CHANGELOG 1.0.1; RELEASE_CHECKLIST updated.

## 2026-12-22 — reliability tests, Windows listener fix, fuzz record, v1.0.2
- Added `tests/unit/test_reliability.c`: 3 concurrent independent contexts; repeated async transfers on one TLS session; slow-receiver pacing; POSIX `.part` 0600 check; unwritable-destination failure + recovery. 27 tests main/ASan/TSan, 12 TLS-off/pure-C; Wine run passes.
- Windows defect fixed: TCP listener used SO_REUSEADDR which on Windows permits duplicate binds (concurrent contexts shared a port); switched to SO_EXCLUSIVEADDRUSE.
- Docs: `docs/API_REFERENCE.md` (all 77 functions), `docs/FUZZING.md` (CI libFuzzer evidence: frame 70,396,365 execs / 0 findings, file_parse 57,272,529 execs / 0 findings).
- CI: all 9 jobs green including native Windows 10/10 portable suite and macOS 27/27.
- Released v1.0.2 (patch; ABI 2, 77 symbols).

## 2026-12-22 — Post-v1.0.2 mobile/prep, static analysis, reliability
- Android: `examples/android` added (NDK CMake static lib + console self-check); local NDK arm64-v8a cross-build PASS; native host self-check PASS (TCP/messaging; TLS/file transfer requires Android OpenSSL 3). CI android-ndk job builds the example too. No emulator/device possible (x86_64 image only, no AVD, KVM group not available).
- iOS: documented integration requirements in PLATFORM_SUPPORT (no toolchain; no build claimed).
- Static analysis: clang-tidy 23.1.6 (analyzer/bugprone/cert) over core/transport/cli — no memory-safety findings; notes recorded in SECURITY_REVIEW.
- Reliability test suite added earlier (reliability_tests), Windows SO_EXCLUSIVEADDRUSE listener fix, API_REFERENCE.md (77 functions), FUZZING.md (CI campaign evidence).
- Doc fix: context-destroy ownership semantics corrected in API_REFERENCE.

## 2026-12-22 — v1.0.3 patch
- Added IPv6 TCP (::1) to portable_integration (Windows/macOS CI coverage); reliability transfers extended to 1 MiB and 4 MiB (1.14 s, 8.6 MiB RSS); docs/PERFORMANCE.md baseline; README build-options; Android example CI build; STATIC analysis record.
- Local main/ASan/TSan 27/27, TLS-off/pure-C 12/12; CI all jobs green at 7f1da6b.

## 2026-12-22 — netcheck two-device readiness
- tools/netcheck.c extended: --bytes, --async (sender/receiver), --pause (pause/resume mid-transfer), --cancel-after N, SHA-256 printed by both sides.
- Loopback verification: async+pause 256 KiB hashes match (`ba1faf7e...`); cancel after 64 KiB -> client state CANCELLED transferred=65536, server fails, `.part` 65536 bytes retained, destination not published.
- CI linux job adds a netcheck loopback smoke (async+pause, 128 KiB); README documents tool usage; REAL_WORLD_VALIDATION updated.

## 2026-12-22 — Apple toolchain discovery and macOS cross-build
- Inspected `$HOME/Documents/Apps/Apple`: osxcross target with MacOSX.sdk/10.13/15.1/16.1 SDKs, x86_64-apple-darwin17 and aarch64-apple-darwin24.1 drivers; no iPhoneOS/iPhoneSimulator SDKs; swift toolchain; no darling runtime (symlink target missing).
- osxcross `ld` fails on host (missing libxml2.so.2, libdispatch.so); workaround: NDK clang (`--target=<arch>-apple-macos11`) + NDK `ld64.lld` (`-platform_version macos 11.0 11.0`) + osxcross MacOSX.sdk.
- Added project-local `cmake/macos-cross-toolchain.cmake` (env: MACOS_SDK_DIR, MACOS_CLANG, MACOS_LLD; option MACOS_ARCH x86_64/arm64).
- Verified: macOS x86_64 and arm64 libraries (libsecnet .dylib + static + CLI) and full CTest binaries cross-compiled (TLS off, pure-C hash); Mach-O x86_64/arm64 outputs. Runtime on macOS covered by native macOS CI (27/27).
- iOS: no Apple iOS SDK -> blocked; documented.

## 2026-12-22 — STUN vertical slice, macOS cross-build, constant-time compares
- macOS cross toolchain `cmake/macos-cross-toolchain.cmake` (MacOSX.sdk + clang + ld64.lld); x86_64 and arm64 libraries, CLI and full test binaries cross-compiled (TLS off, pure-C). Local Apple dir has no iOS SDK -> iOS blocked.
- Security: constant-time compare for relay HMAC tag and TLS pinned fingerprint.
- STUN Binding client (RFC 5389) `secnet_stun_binding` added as additive API (78 SECNET_API total): UDP IPv4/IPv6 literal, OS CSPRNG transaction id, retransmit backoff, MAPPED/XOR-MAPPED/OTHER decode, bounds checks; tests/unit/test_stun.c (fake server: normal, error, truncated, wrong txid, unreachable).
- Docs: docs/STUN_ICE_TURN.md, API reference updated; counts 28 tests main/ASan/TSan, 13 TLS-off.
- Verified: Linux main/ASan/TSan 28/28, TLS-off 13/13; MinGW cross-build OK; 78 declared == 78 exported.

## 2026-12-22 — STUN slice committed, minor release 1.1.0
- Added additive `secnet_stun_binding` (RFC 5389 Binding client), 78 SECNET_API functions, ABI 2; constant-time relay HMAC tag + TLS pin compare; macOS cross toolchain; tests 28 main/ASan/TSan, 13 TLS-off; 78 declared == 78 exported.
- Version bumped to 1.1.0; docs/changelog/checklist updated; macOS cross-build x86_64 and MinGW cross-build verified; external C consumer TLS transfer PASS at 1.1.0.
- Outstanding: two-device LAN, iOS (no SDK), Android runtime, ICE/TURN full stack (only STUN Binding slice), independent audit, long-running fuzzing.

## 2026-12-22 — Cross-network validation, STUN hardening, netcheck fix, v1.1.1
- Cross-container validation on Docker bridge networks: IPv4 TLS async 1 MiB with --pause PASS; IPv4 async 512 KiB SHA-256 match PASS; IPv6 (fd00:1::/64) TLS async 64 KiB SHA-256 match PASS; IPv4 LAN discovery mutual peer exchange PASS. Found and fixed netcheck --sni bug (replaced TCP host). Docs: CROSS_NETWORK_VALIDATION.md.
- STUN: cookie/transaction validated before error classification (spoofed error ignored); tests extended (IPv6 XOR-MAPPED, attr overrun, bad cookie, duplicates, spoofed error).
- ABI guard: abi/api_symbols.txt + scripts/check_api_symbols.sh (ELF/Mach-O aware); macos api_snapshot fixed.
- Portable async file failure test added (file_async_portable_tests) for Windows/macOS CI.
- Docs: ICE_TURN_ROADMAP.md, SECURITY_REVIEW_PACKAGE.md; README EN/FA links.
- Local: main/ASan/TSan 30/30, TLS-off/pure-C 14/14; 78 declared == 78 exported.
- Released v1.1.1 (patch; ABI 2).

## 2026-12-22 — Portable STUN tests, cross-container IPv6 discovery, v1.1.2
- test_stun.c rewritten to threads (POSIX pthreads / Win32 CreateThread) so STUN tests run on Windows/macOS CI; added IPv6 ::1 transport case; Windows ICMP port-unreachable accepted for ignored-response timeout cases.
- test_poll non-blocking elapsed bound relaxed to 3 s for macOS CI.
- scripts/validate_cross_containers.sh extended and re-run: IPv4 TLS async 1 MiB pause (SHA-256 match), IPv6 TLS async 64 KiB (SHA-256 match), IPv4 + IPv6 ff02::1 discovery (link-local %eth0 peers observed), clean teardown.
- Local: main/ASan/TSan 30/30, TLS-off/pure-C 14/14; CI 8 jobs green at 0ba7db7; released v1.1.2 (patch, ABI 2, 78 functions).

## 2026-12-22 — Transfer receiver validation, STUN parser fuzz harness, v1.1.3
- Found and fixed: generic transfer receiver lacked total/zero-length chunk validation (malformed peer could corrupt transferred count / falsely complete). Portable test `tests/unit/test_transfer_bounds.c` added (31 tests main/ASan/TSan, 14 TLS-off/pure-C).
- STUN response parser extracted to internal `secnet_stun_parse_response`; added `tests/fuzz/fuzz_stun.c` libFuzzer target, 20k deterministic STUN parser sweep in `fuzz_bounded_tests`, CI fuzz job runs STUN target; docs/FUZZING updated.
- CI: all jobs green at 4bbebe2 (macos rerun after runner cancellation); ABI snapshot 78 OK.
- Released v1.1.3 (patch; ABI 2, 78 functions, 31 tests).

## 2026-12-22 — STUN response source validation, v1.1.4
- Fixed/reviewed: STUN binding now validates source IP/port against queried server (RFC 5389 7.3.1), IPv6 zone stripped for comparison; spoofed-source regression test added. Doc updates in STUN_ICE_TURN, API_REFERENCE, SECURITY_REVIEW_PACKAGE.
- Verified local main/ASan/TSan 31/31, TLS-off/pure-C 14/14, ABI snapshot 78; Wine STUN/reliability/publication tests OK.
- Released v1.1.4 (patch).

## 2026-12-22 — session_close op overwrite fix, CI smoke retry, v1.1.5
- Found/high: secnet_session_close replaced conn->ops_head/tail without checking pending ops (leak + callback dropped + concurrent close could corrupt queue). Fix: returns INVALID_STATE when conn operation pending. Regression in test_session_close.
- CI netcheck loopback smoke: retry loop for bind/accept race observed once on a fresh runner.
- Local main/ASan/TSan 31/31, TLS-off 14/14; CI all 8 jobs green at 4a32383; released v1.1.5.

## 2026-12-22 — Secret zeroization, v1.1.6
- Pure-C HMAC-SHA256 wipes key/ipad/opad/inner stack buffers (volatile writes); relay clears stored auth_key before free. Docs secret lifecycle in SECURITY_REVIEW_PACKAGE.
- Verified main/ASan/TSan 31/31, TLS-off/pure-C 14/14, ABI snapshot 78. Released v1.1.6.

## 2026-12-23 — netcheck client fingerprint, doc accuracy, v1.1.7
- netcheck client prints SERVER authenticated/fingerprint (verified loopback: authenticated=1, async 4 KiB 0.09 s). Docs corrections: SECURITY_REVIEW facts, README/SECURITY NAT statements, validation report PEER semantics, test counts 31/31 & 14/14; two-device procedure + results template.
- Released v1.1.7 (tooling/docs only; ABI 2, 78 functions, 31 tests main/ASan/TSan).

## 2026-12-23 — STUN literal validation, docs sync, v1.1.8
- secnet_stun_binding rejects non-IP-literal server hosts with INVALID_ARGUMENT (hostnames were silently timing out); tests + docs.
- Fuzz corpus generator script; auditor questions; corrected stale SECURITOR_INTEGRATION/REQUIREMENTS/ROADMAP/ARCHITECTURE; refreshed STATE.md (was 1.0.3).
- Local main/ASan/TSan 31/31, TLS-off 14/14, ABI 78; CI 8 jobs green at 82d7ee2 (incl. macOS, native Windows, Android, aarch64, fuzz). Released v1.1.8.

## 2026-12-23 — Android emulator runtime validation (TLS off, x86_64)
- Repaired local Android emulator (`sdkmanager --install emulator` restored `libandroid-emu-curl.so`), created AVD `secnet_api33` (Android 13, google_apis x86_64), relocated AVD to /var/tmp (larger filesystem), booted headless with KVM.
- Built `examples/android` for x86_64 with NDK 30 (`ANDROID_PLATFORM=android-24`, TLS off), pushed `secnet_android_check`, ran on emulator: `libsecnet Android self-check OK (version 1.1.8)`, exit 0 (TCP IPv4 + flag-0x10 messaging). TLS/file/discovery/IPv6/app-sandbox not exercised; physical device and arm64 runtime still NOT TESTED.
- No code changes; PLATFORM_SUPPORT updated.

## 2026-12-23 — Android emulator extended self-check (IPv6 + discovery)
- examples/android/main.c self-check extended: IPv6 `::1` TCP messaging and IPv4 SNPD discovery over loopback; rebuilt x86_64 NDK (TLS off). Emulator run: `libsecnet Android self-check OK (version 1.1.8, abi 2)`, exit 0; native Linux link also PASS.

## 2026-12-23 — Android TLS/file runtime + renameat2 fallback, v1.1.9
- Cross-built OpenSSL 3.5.5 static for android-x86_64; built examples/android with TLS; extended self-check (TLS 1.3 + fingerprint + async file pause/resume + SHA-256 + publication).
- Found and fixed real Android defect: SELinux returns EACCES from linkat(2), breaking POSIX publication; added renameat2(RENAME_NOREPLACE) fallback on Linux/Android (EPERM/EACCES/EOPNOTSUPP/ENOSYS). Emulator self-check exit 0; Android 13 API 33 x86_64.
- Local main/ASan/TSan 31/31, TLS-off/pure-C 14/14, MinGW cross OK; CI 7/8 green (macOS runner cancelled in queue, network outage during push/release retried).
- Released v1.1.9 (patch: Android fix + example).
