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


## T0-6 TLS 1.3 integration (2026-12-19)
- OpenSSL 3.5.5 (system), GCC 15.2.0, CMake 4.2.3.
- Commands: cmake -S . -B build && cmake --build build && ctest --test-dir build --output-on-failure -> PASS 4/4 (core_unit, tcp_integration, async_framing, tls_integration).
- ASan/UBSan build (-DSECNET_ENABLE_SANITIZERS=ON) -> PASS 4/4, no leaks.
- TLS-off build (-DSECNET_WITH_TLS=OFF) -> PASS 3/3; TLS API stubs return SECNET_ERR_UNSUPPORTED.
- Coverage: TLS1.3 handshake; cert chain/hostname/IP verification; SNI; self-signed/untrusted/expired/mismatch rejection; sync + async + framed encrypted I/O; 4 KiB payload; graceful close_notify shutdown; handshake timeout; read timeout; shutdown timeout; cancel during handshake; callback-driven close reentrancy; 3 concurrent TLS connections; invalid config/cert/key/handles.
- Limitations: Linux only; no mutual TLS; no TSan/thread-safety claim; no benchmark numbers recorded.


## T0-7 Resource Cleanup (2026-12-19)
- Command: `cmake --build build && ctest --test-dir build --output-on-failure`
- Result: PASS 5/5 (core_unit, tcp_integration, async_framing, tls_integration, cleanup_tests).
- ASan/UBSan: PASS 5/5, no leaks.
- TLS-off: PASS 3/3.
- Coverage: context destroy with active listener, active connections, active TLS connections.


## T0-8 Peer/Session Lifecycle (2026-12-19)
- Command: cmake --build build && ctest --test-dir build --output-on-failure
- Result: PASS 6/6 (core_unit, tcp_integration, async_framing, tls_integration, cleanup_tests, peer_session_tests).
- ASan/UBSan: PASS 6/6, no leaks.
- TLS-off: PASS 4/4.
- Coverage: peer create/destroy, connection association, session create/destroy, session establish without TLS (fails), basic TLS session establish structure.

## T0-9 Generic Transfer Engine (Stage 3, 2026-12-19)
- Command: `cmake --build build && ctest --test-dir build --output-on-failure`
- Result: PASS 7/7 (core_unit, tcp_integration, async_framing, tls_integration, cleanup_tests, peer_session_tests, transfer_tests).
- ASan/UBSan: PASS 7/7, no leaks.
- TLS-off build: PASS 4/4 (transfer_tests guarded by SECNET_WITH_TLS).
- Coverage: end-to-end TLS 1.3 transfer between forked peer processes, 4 chunks x 256 bytes, DATA/ACK framing, sequence checks, progress/state completion, transcript content verification.
- Not covered: loss/corruption recovery, duplicate handling, resume (reserved for file transfer stage), transfer over non-TLS connections.

## T0-10 File Transfer (Stage 4, 2026-12-19)
- Command: `cmake --build build && ctest --test-dir build --output-on-failure`
- Result: PASS 8/8 (adds file_tests).
- ASan/UBSan: PASS 8/8, no leaks.
- TLS-off: PASS 4/4.
- Coverage: forked TLS 1.3 file transfer (payload.bin 1024 bytes, 256-byte chunks), byte-for-byte content match, overwrite rejected with SECNET_ERR_EXISTS.
- Not covered: actual resume across interrupted transfer, path traversal attempt payloads, disk-full simulation, max_size rejection end-to-end (unit-covered by checks).

## T0-11 LAN Discovery (Stage 5, 2026-12-19)
- Command: `ctest --test-dir build --output-on-failure` -> PASS 9/9 (adds discovery_tests).
- ASan/UBSan: PASS 9/9.
- TLS-off: PASS 5/5.
- Coverage: two contexts on 127.0.0.1 loopback via 255.255.255.255 broadcast on port 48501, mutual announce/receive, peer_id + service_port + source IP checks, get_peers list, stop/destroy cleanup.
- Limitations: IPv4 broadcast only; IPv6/multicast not implemented; Windows UDP path compiles conceptually but NOT_TESTED; real LAN unverified.

## T0-12 Relay Readiness (Stage 6, 2026-12-19)
- Command: ctest --test-dir build --output-on-failure -> PASS 10/10 (adds relay_tests).
- ASan/UBSan: PASS 10/10.
- TLS-off: PASS 6/6.
- Coverage: two clients connect to relay with same room, handshake+pairing, bidirectional opaque forwarding ("hello-relay" and "back").
- Limitations: relay is unauthenticated pairing-only boundary; STUN/ICE/TURN deferred (see .circular/DECISIONS.md); real WAN/NAT not verified.

## T0-13 TLS Hardening / mTLS (Stage 7, 2026-12-19)
- Command: ctest --test-dir build --output-on-failure -> PASS 11/11 (adds mtls_tests).
- ASan/UBSan: PASS 11/11, no leaks.
- TLS-off: PASS 6/6.
- Coverage: mTLS handshake with client cert; SHA-256 peer fingerprint extraction + pin match; pin mismatch -> client SECNET_ERR_AUTH; server require_client_cert with no client cert -> server handshake fails (client may see completed per TLS 1.3 alert timing); legacy server-auth handshake unaffected; invalid pin/require_client_cert config rejection.
- Note: TLS 1.3 semantics — the enforcing side reports failure while the other side may report success before close; documented behavior.

## T0-14 Cross-Platform Portability (Stage 8, 2026-12-19)
- Linux main: PASS 11/11; ASan/UBSan PASS 11/11; TLS-off PASS 6/6.
- Windows cross (x86_64-w64-mingw32-gcc, SECNET_WITH_TLS=OFF, tests off): CONFIGURED+BUILT (libsecnet.a + libsecnet.dll); NOT TESTED (no runtime).
- Windows MinGW source compile all core/transport .c with -Werror (no TLS): PASS.
- Windows TLS compile: NOT VERIFIED (no MinGW OpenSSL 3 headers on host).
- Linux aarch64 cross (aarch64-linux-gnu-gcc, TLS off, tests off): CONFIGURED+BUILT; NOT TESTED.
- macOS/Android/iOS: NOT VERIFIED.

## T0-15 Public API / External Consumer (Stage 9, 2026-12-19)
- Install: cmake --install build --prefix /tmp/kilo/secnet-install -> PASS (targets + secnetConfig.cmake + secnetConfigVersion.cmake + header).
- External consumer: cmake -S examples/consumer -B /tmp/kilo/consumer-build -DCMAKE_PREFIX_PATH=/tmp/kilo/secnet-install && cmake --build -> PASS (no warnings).
- Run: /tmp/kilo/consumer-build/secnet_consumer build/test-certs -> "external consumer TLS transfer OK" EXIT 0.
- Main CTest still 11/11 PASS.
- Consumer uses only public header; no private include paths.

## T0-16 Final Verification (Stage 10, 2026-12-19)
- Main: CTest 11/11 PASS.
- ASan/UBSan: CTest 11/11 PASS.
- TLS-off: CTest 6/6 PASS.
- Install + external consumer: PASS (already verified Stage 9; re-run after final changes not required for code unchanged except docs/CI).
- CI workflow added for Linux and MinGW cross; workflow execution on GitHub NOT VERIFIED locally.

## T0-17 Session Close Lifecycle Fix (post-Stage-10)
- Command: ctest --test-dir build --output-on-failure -> PASS 12/12 (adds session_close_tests).
- ASan/UBSan: PASS 12/12.
- TLS-off: PASS 6/6.
- Coverage: ESTABLISHED sessions close via TLS shutdown (both sides CLOSED after callback), destroy rejected while CLOSING/ESTABLISHING, peer destroy with session cleanup.

## T0-18 Reference-safety fixes (post-Stage-10)
- Main 12/12 PASS; ASan/UBSan 12/12 PASS; TLS-off 6/6 PASS.

## T0-19 Defect review fixes (post-Stage-10)
- Main 12/12 PASS; ASan/UBSan 12/12 PASS; TLS-off 6/6 PASS.

## T0-20 Lifecycle/reconnect + docs accuracy (post-Stage-10)
- Main 12/12 PASS; ASan/UBSan 12/12 PASS; TLS-off 6/6 PASS.
- session_close_tests now also verifies peer disconnect state after connection close and reconnect with a fresh session on the same peers.
- SECURITY.md, ROADMAP.md, ARCHITECTURE.md, REQUIREMENTS.md rewritten to reflect actual implementation.

## T0-21 Static analysis (post-Stage-10)
- GCC -fanalyzer: clean on src/core/*.c, src/transport/{connection,frame,tls}.c (TLS on).
- clang-tidy clang-analyzer/bugprone: no high-signal findings after fixes (style-only warnings remain: memcpy_s recommendations, signed bitwise on uint8_t, reserved _POSIX_C_SOURCE).
- Main 12/12 PASS; ASan/UBSan 12/12 PASS; TLS-off 6/6 PASS.

## T0-22 TSan + peer info truncation fix (post-Stage-10)
- TSan build (-fsanitize=thread): PASS 12/12.
- Main 12/12 PASS; ASan/UBSan 12/12 PASS; TLS-off 6/6 PASS.
- Found and fixed strncpy non-termination in secnet_peer_get_info (cert_fingerprint 64 chars).

## T0-23 Full clean verification (2026-12-20)
- Clean main build: PASS; CTest 12/12 PASS.
- Clean ASan/UBSan build: PASS; CTest 12/12 PASS.
- Clean TSan build: PASS; CTest 12/12 PASS.
- Clean TLS-off build: PASS; CTest 6/6 PASS.
- Install + external consumer: PASS ("external consumer TLS transfer OK").
- Cross-builds (TLS off, tests off): MinGW Windows x86_64 PASS; aarch64 Linux PASS.
- Git: main clean, no other branches/worktrees; HEAD == origin/main == f326d81.

## T0-24 Stage B API/ABI audit (2026-12-20)
- Declared public API: 69 functions; implemented in libsecnet.a: all 69 present.
- Shared symbol export after fix: exactly 69 (nm -D --defined-only build/libsecnet.so).
- C++17 header compile (-Wall -Wextra -Werror): PASS.
- Main CTest 12/12 PASS; install + consumer PASS after visibility change.
- MinGW cross-build re-verified (DLL exports restricted to SECNET_API).

## T0-25 Stage C release engineering (2026-12-20)
- Release build (-DCMAKE_BUILD_TYPE=Release): CTest 12/12 PASS (after -UNDEBUG test fix).
- Debug build: CTest 12/12 PASS.
- Static-only build (-DSECNET_BUILD_SHARED=OFF): PASS.
- Install layout: include/secnet/secnet.h, lib/libsecnet.a, lib/libsecnet.so -> .so.0 -> .so.0.1.0, lib/cmake/secnet/{secnetConfig,ConfigVersion,Targets}.cmake.

## T0-26 Stage D/F real-world validation + Securitor integration (2026-12-20)
- netcheck loopback TLS 1.3: PASS (session, 64 KiB transfer pattern-verified, 64 KiB file byte-equal).
- netcheck over host Wi-Fi IP (SNI localhost): PASS; PEER authenticated=1 fingerprint 7b410ec9...
- netcheck mTLS (server require_client_cert + client cert): PASS; authenticated=1.
- cert verification negative (IP SNI 10.194.248.169 not in SAN): correctly rejected.
- discovery CLI two processes port 47899: PASS (mutual PEER entries, service ports).
- Out-of-tree `git archive HEAD` export: build PASS, CTest 12/12 PASS.
- Securitor adapter compiled unmodified against our header/lib: PASS; status driver: compiled=1 version=0.1.0.
- NOT TESTED: second physical device (unavailable), real LAN/WAN, other OS runtimes.
- pkg-config: installed relocatable secnet.pc; --libs and --static --libs verified.

## T0-27 Stage H/I security fixes and release (2026-12-20)
- Main 12/12 PASS; ASan/UBSan 12/12 PASS; TSan 12/12 PASS; TLS-off 6/6 PASS (after peer-destroy guard + link() publish fix).
- transfer_tests now asserts secnet_peer_destroy rejects while a transfer references the session.
- git diff --check clean.

## T0-28 File-transfer edge-case coverage (2026-12-20)
- file_tests extended: 8 scenarios all PASS (normal, exists, empty, UTF-8 name, 300 KB/64 KiB chunks, resume from .part, non-directory receiver path, missing source; plus invalid sender filename at create).
- Main 12/12 PASS; ASan/UBSan 12/12 PASS; TLS-off 6/6 PASS.

## T0-29 SIGPIPE interruption validation (2026-12-20)
- netcheck: server killed with SIGKILL after TRANSFER SENT during file transfer -> client exits 1 with "file send failed: 8" (SECNET_ERR_IO); previously exit 141 (SIGPIPE).
- Main 12/12 PASS; ASan/UBSan 12/12 PASS; TSan 12/12 PASS; TLS-off 6/6 PASS.

## T0-30 SIGPIPE regression test
- sigpipe_tests: PASS; main 13/13 PASS; ASan/UBSan 13/13 PASS; TSan 13/13 PASS; TLS-off 6/6 PASS.

## T0-31 Release 0.1.1 verification (2026-12-20)
- Main 13/13 PASS; ASan/UBSan 13/13 PASS; TSan 13/13 PASS; Release 13/13 PASS; Debug 13/13 PASS; TLS-off 6/6 PASS.
- Install: pkg-config Version 0.1.1; shared lib exports 69 symbols; external consumer PASS.
- Cross-builds: MinGW Windows x86_64 (TLS off) PASS; aarch64 Linux (TLS off) PASS.

## T0-32 TLS-through-relay validation (2026-12-20)
- relay_tls_tests: two connections paired via relay "tlsroom"; TLS 1.3 session established on both sides; framed messages exchanged both directions; client peer authenticated=1 with 64-hex fingerprint.
- Main 14/14 PASS; ASan/UBSan 14/14 PASS; TLS-off 6/6 PASS.

## T0-33 Discovery TTL/dedupe + duplicate-chunk validation (2026-12-20)
- discovery_tests: dedupe keeps 1 entry; TTL-expired peer removed from get_peers.
- transfer_dup_tests: duplicate DATA re-ACKed (flags 0x02, seq 0), receiver returns SECNET_ERR_AGAIN, subsequent chunk completes transfer.
- Main 15/15 PASS; ASan/UBSan 15/15 PASS; TSan 15/15 PASS; TLS-off 6/6 PASS.

## T0-34 0.2.0 integrity, relay auth, CLI (2026-12-20)
- Main 15/15 PASS; ASan/UBSan 15/15 PASS; TSan 15/15 PASS; TLS-off 6/6 PASS.
- file_tests adds expected_sha256 pin mismatch -> SECNET_ERR_INTEGRITY (both sides).
- relay_tests adds authenticated room: wrong-secret client cannot pair; valid pair forwards data.
- CLI smoke: listen+connect over TLS 1.3 with message and 8192-byte file; received file SHA-256 equals source (ca8062188fd8e7b3f093922ef58af383f9fbd4b4bba779d43479e86723584a78); listen prints message and file digest; peer fingerprint printed on client; overwrite protection refused same-dir destination; relay CLI started with auth; discover CLI listed peer a from host IP.

## T0-35 0.2.0 portability and packaging (2026-12-20)
- Main 15/15 PASS; ASan/UBSan 15/15 PASS; TSan 15/15 PASS; TLS-off 6/6 PASS.
- Pure-C SHA-256/HMAC vectors match hashlib/hmac (abc -> ba7816bf...; HMAC key -> f7bc83f4...).
- MinGW Windows x86_64 (TLS off): libsecnet.a + secnet.exe built.
- aarch64 Linux (TLS off): libsecnet.a + secnet built.
- Install: bin/secnet, lib/libsecnet.so.0.2.0 (+ symlinks), include/secnet/secnet.h,
  cmake/secnet/{Config,ConfigVersion,Targets}, pkgconfig/secnet.pc; installed CLI runs.

## T0-36 CLI relay scenario (2026-12-20)
- secnet relay --auth roomsecret; secnet connect + secnet listen with --relay/--room/--relay-auth: both exit 0; TLS 1.3 session established via relay; listen printed "message: via-relay"; client printed peer fingerprint.

## T0-37 Release 0.2.1 verification (2026-12-20)
- Main 15/15 PASS; ASan/UBSan 15/15 PASS; TSan 15/15 PASS; TLS-off 6/6 PASS.
- Install: bin/secnet 0.2.1, libsecnet.so.0.2.1, pkg-config 0.2.1; external consumer PASS.
- MinGW Windows x86_64 (TLS off): BUILT; aarch64 Linux (TLS off): BUILT.

## T0-38 Defect fixes: poll cap, corrupt part cleanup, long-key HMAC (2026-12-20)
- Main 15/15 PASS; ASan/UBSan 15/15 PASS; TSan 15/15 PASS; TLS-off 6/6 PASS.
- Long-key HMAC-SHA256 fallback matches Python hmac (b'A'*100, 'msg' -> 4444a6268d12b5d1...).
- file_tests: pin mismatch leaves neither pin.bin nor pin.bin.part.

## T0-39 CLI file-only path + throughput (2026-12-20)
- `secnet listen --recv-dir ...` + `secnet connect --send-file big.bin` (8 MiB): PASS in 0.557s (14.4 MiB/s), matching SHA-256 936c8ce8...
- Message reception is now `--expect-message` opt-in on both commands.
- Main 15/15 PASS; TLS-off 6/6 PASS.

## T0-40 Real interrupted transfer + resume validation (2026-12-20)
- 200 MiB source; receiver killed with SIGKILL at 121,700,352 bytes (.part left); second run resumed and completed; final SHA-256 9c137dc4cdfbe1c573e60024f9e7534868c3b1809536de3cd9d84eafd69df07a matches source; .part removed.
- 8 MiB TLS file transfer throughput ~14.4 MiB/s on loopback (64 KiB chunks).

## T0-41 Release 0.2.2 verification (2026-12-20)
- Main 15/15 PASS; ASan/UBSan 15/15 PASS; TSan 15/15 PASS; TLS-off 6/6 PASS.
- Install: bin/secnet 0.2.2, libsecnet.so.0.2.2; external consumer PASS; MinGW/aarch64 cross-builds PASS.

## T0-42 Relay half timeout + doc install (2026-12-20)
- relay_tests and relay_tls_tests PASS; main 15/15, ASan 15/15, TSan 15/15, TLS-off 6/6; MinGW/aarch64 cross-builds PASS.
- Install tree includes share/doc/secnet (README, LICENSE, docs/*.md).

## T0-43 Unbounded wait_any set (2026-12-20)
- Main 15/15 PASS; ASan/UBSan 15/15 PASS; TSan 15/15 PASS; TLS-off 6/6 PASS; MinGW (libsecnet.a, secnet.exe) and aarch64 (libsecnet.a, secnet) cross-builds PASS.

## T0-44 Input validation hardening (2026-12-20)
- CLI rejects non-numeric/out-of-range ports and seconds with exit 2 (listen/connect/discover/relay).
- Main 15/15 PASS; ASan/UBSan 15/15 PASS; TSan 15/15 PASS; TLS-off 6/6 PASS; MinGW/aarch64 cross-builds PASS.
- clang-tidy (clang-analyzer, bugprone) clean on changed files except known false-positive stream warnings.

## T0-45 File symlink/TOCTOU hardening (2026-12-20)
- file_tests scenario "link.bin": pre-created `.part` symlink to victim file; receiver rejects with SECNET_ERR_IO; victim content unchanged; no link.bin created.
- Main 15/15 PASS; ASan/UBSan 15/15 PASS; TSan 15/15 PASS; TLS-off 6/6 PASS; MinGW and aarch64 cross-builds PASS.

## T0-46 CLI env-based relay secrets (2026-12-20)
- Relay + connect + listen using --auth-env/--relay-auth-env SECNET_ROOM_KEY: TLS session established via authenticated relay, message exchanged, exit 0; secret absent from all logs.
- Main 15/15, ASan 15/15, TLS-off 6/6 PASS; MinGW cross-build PASS.

## T0-47 Frame desync fail-closed (2026-12-20)
- frame_errors_tests: idle timeout leaves connection OPEN; bad frame version -> SECNET_ERR_UNSUPPORTED + FAILED; oversized declared length -> SECNET_ERR_LIMIT + FAILED; partial header timeout -> SECNET_ERR_TIMEOUT + FAILED.
- Main 16/16 PASS; MinGW cross-build (libsecnet.a, secnet.exe) PASS.

## T0-48 CLI graceful SIGINT (2026-12-20)
- `secnet listen --seconds 30` terminated within ~0.5 s after SIGINT (no accept error printed).
- Main 16/16 PASS; MinGW cross-build (libsecnet.a, secnet.exe) PASS.

## T0-49 Single-active-transfer-per-session guard (2026-12-20)
- transfer_tests: second transfer create on same session returns SECNET_ERR_INVALID_STATE; first transfer completes normally.
- Main 16/16; ASan/UBSan 16/16; TSan 16/16; TLS-off 7/7; MinGW/aarch64 cross-builds PASS.

## T0-50 Session closed on connection close (2026-12-20)
- session_close_tests: after reconnect + establish, closing both connections makes both sessions SECNET_SESSION_CLOSED without explicit session_close; destroy succeeds after.
- Main 16/16; ASan/UBSan 16/16; TSan 16/16; TLS-off 7/7; MinGW/aarch64 cross-builds PASS.

## T0-51 Peer connection setter robustness (2026-12-20)
- Main 16/16; ASan/UBSan 16/16; TSan 16/16; TLS-off 7/7; MinGW/aarch64 cross-builds PASS.

## T0-52 CLI discover deduplicated output (2026-12-20)
- Two discover processes: each peer printed exactly once (lines=1); main 16/16 PASS; MinGW cross-build PASS.

## T0-53 Relay multi-pair isolation (2026-12-20)
- relay_tests: 4 clients in room "mroom" form exactly two isolated pairs; pair-1 traffic not delivered to other clients; remaining two clients exchange data.
- Main 16/16; ASan/UBSan 16/16; TSan 16/16; TLS-off 7/7 PASS.

## T0-54 Discovery announce scheduling + README (2026-12-20)
- CLI discover two processes: peer discovered within 2 s window; main 16/16, ASan 16/16, TSan 16/16, TLS-off 7/7 PASS.

## T0-55 Relay capacity enforcement (2026-12-20)
- relay_tests: max_pairs=1 relay closes an extra unpaired client; established pair still exchanges data. Main 16/16, ASan 16/16, TSan 16/16, TLS-off 7/7, MinGW PASS.

## T0-56 File transfer run re-entry guard (2026-12-20)
- file_tests failure scenarios: second secnet_file_run on failed descriptor returns SECNET_ERR_INVALID_STATE.
- Main 16/16; ASan/UBSan 16/16; TSan 16/16; TLS-off 7/7; MinGW PASS.

## T0-57 Failure-path and resume validation (2026-12-20)
- Authenticated relay: wrong-secret client and legacy (no-secret) client against auth relay both fail cleanly (TLS/session establish failed, exit 1).
- Sender killed with SIGKILL mid 200 MB transfer: receiver exits 1 with "file receive failed: io error", `.part` (54,525,952 bytes) preserved; restart resumed from `.part` and completed with matching SHA-256 e903c68f...
- Small file (20 MB) may complete before kill (expected timing); use 200 MB for interruption test.

## T0-58 Relay backpressure + ordered drain (2026-12-20)
- relay_tests backpressure scenario: sender blocks after bounded buffering (total_sent > 0), drain via relay returns every byte in order (total_recv == total_sent).
- Main 16/16; ASan/UBSan 16/16; TSan 16/16; TLS-off 7/7 PASS.

## T0-59 Transfer failure on lost connection (2026-12-20)
- transfer_tests: unfinished receiver transfer after connection close returns SECNET_ERR_INVALID_STATE and reports state FAILED; session/connection teardown succeeds.
- Main 16/16; ASan/UBSan 16/16; TSan 16/16; TLS-off 7/7; MinGW PASS.

## T0-60 Release pages published (2026-12-20)
- GitHub releases v0.2.11 through v0.2.19 created successfully after API recovery.

## T0-61 File-transfer terminal state hardening (2026-12-20)
- file_tests: completed receiver descriptor rejects cancel (INVALID_STATE); failure scenarios already assert failed-run reject.
- Main 16/16; ASan/UBSan 16/16; TSan 16/16; TLS-off 7/7; MinGW/aarch64 cross-builds PASS.

## T0-62 Relay poll timeout contract (2026-12-20)
- relay_tests: 50 consecutive seqnet_relay_poll(relay, 0) calls with queued data return in <2 s and data still arrives.
- Main 16/16; ASan/UBSan 16/16; TSan 16/16; TLS-off 7/7; MinGW PASS.

## T0-63 Discovery malformed packet handling (2026-12-20)
- discovery_tests: 7 malformed packets rejected (no peers registered); valid SNPD packet accepted (peer "ember", port 5031).
- Main 16/16; ASan discovery_tests PASS; TLS-off 7/7; MinGW PASS.

## T0-64 Poll contract + callback reentrancy (2026-12-20)
- poll_tests: context_poll(0) x1000 < 500 ms; discovery_poll(0) x2000 < 500 ms; raw SNPD datagram ingested with timeout 0; positive timeout ~50 ms returns >= 40 ms.
- reentrancy_tests: progress callback cancels transfer and tries destroy; destroy -> INVALID_STATE, send returns SECNET_ERR_CANCELLED with sent 0, state CANCELLED, callback fired once, second cancel INVALID_STATE.
- Main 18/18; ASan/UBSan 18/18; TSan 18/18; TLS-off 8/8 PASS.

## T0-65 P0 operation-callback UAF fix + relay handshake validation (2026-12-20)
- Reproducer under ASan: secnet_operation_cancel called from completion callback previously read freed memory; now passes clean.
- op_cancel_tests: callback-time cancel (double call, idempotent), cancel of a queued op before polling.
- relay_tests: malformed handshakes (bad magic, room_len 0, room_len 200, truncated SNRA tag, wrong tag, garbage) all rejected; valid authenticated pair still exchanges data afterwards.
- Main 19/19; ASan/UBSan 19/19; TSan 19/19; TLS-off 9/9 PASS; MinGW cross-build PASS.

## T0-66 File callback reentrancy + relay fuzz-style handshakes (2026-12-20)
- reentrancy_tests: file progress callback tries destroy (INVALID_STATE) and cancel (OK); sender returns SECNET_ERR_CANCELLED, info.cancelled=1.
- relay_tests: 60 random/biased handshake buffers rejected; valid pair unaffected.
- Main 19/19; ASan/UBSan 19/19; TSan 19/19; TLS-off 9/9; MinGW/aarch64 PASS.

## T0-67 Pseudo-random parser sweeps (2026-12-20)
- discovery_tests: 200 deterministic random datagrams rejected, no crash, only prior valid peer remains.
- frame_errors_tests: 40 deterministic random frames with valid version; errors mapped to documented codes; no crash under ASan/UBSan/TSan.
- Main 19/19; ASan/UBSan 19/19; TSan 19/19; TLS-off 9/9 PASS.

## T0-68 Stage H docs/ABI consistency (2026-12-20)
- Symbol audit: 72 declared API, 72 implemented, 72 exported, 0 extra.
- Installed tree: bin/secnet, lib/libsecnet.a, lib/libsecnet.so.0.2.26; C consumer (external consumer TLS transfer OK) and C++17 consumer (secnet 0.2.26 abi 2) PASS.

## T0-69 0.3.0 IPv6 discovery + async file transfer (2026-12-21)
- discovery_tests: IPv6 loopback SNPD datagram received (peer id v6tx, host contains ':', port 5036).
- file_async_tests: 3.5 KiB file transferred via async sender/receiver over TLS loopback with pause/resume, progress callbacks, SHA-256, byte-equal output; COMPLETED both sides; 60 s timeout guard.
- Main 20/20 PASS; ASan/UBSan 20/20 PASS; TLS-off 9/9 PASS; 77 declared/implemented/exported symbols.

## T0-70 0.3.1 IPv6 interface scope + 16 MiB async transfer (2026-12-21)
- Real IPv6 multicast on Wi-Fi interface (ff02::1): two CLI processes discover each other's link-local address with scope suffix (`fe80::...%wlx...`); raw SNPD multicast from Python received (peer v6tx port 5037).
- IPv6 link-local scope preserved in `secnet_sock_udp6_recv` (`%ifname`/`%N` suffix).
- `file_async_large_tests`: 16 MiB async file transfer over TLS loopback (64 KiB chunks) in 0.216 s; byte-equal; main 21/21 PASS; ASan/LSan 21/21 PASS.

## T0-71 0.3.2 async interruption + resume (2026-12-21)
- `file_async_resume_tests`: 4 MiB async transfer cancelled at 256 KiB by receiver -> state CANCELLED, `.part` retained (262144 bytes), destination not published; fresh async receiver resumes from `.part` and completes with matching SHA-256 and byte-equal output; `.part` removed after publication.
- Main 22/22 PASS; ASan/UBSan 22/22 PASS.

## T0-72 TSan at 0.3.2 (2026-12-21)
- TSan build: 22/22 PASS.

## T0-73 v1.0.0 Stage 1 async failure tests (2026-12-21)
- `file_async_failures_tests` (23rd test): META-stage (close before META, partial META, malformed META, destination exists, stale oversized `.part`, cancel/pause during negotiation) and FIN-stage (SHA-256 mismatch removed `.part`/no publish, partial FIN retained `.part`, lost final ACK completes after verified publish). Main 23/23, ASan/UBSan 23/23, TSan 23/23, TLS-off 9/9 PASS.

## T0-74 v1.0.0 Stage 2 Windows publication security (2026-12-21)
- `secnet_file_win_publish_tests.exe` (MinGW x86_64, TLS off): existing destination refuses overwrite (`SECNET_ERR_EXISTS`), resume offset, directory destination refused, junction rejected, symlink `.part` rejected (conditional on reparse attributes exposed), cleanup via FileDispositionInfo. Result: PASS under Wine (symlink attr checks skipped by Wine); native Windows runtime still BLOCKED.
- Linux main/ASan/TSan 23/23, TLS-off 9/9, TLS-off pure-C hash (`-DSECNET_HASH_USE_OPENSSL=OFF`) 9/9; aarch64 TLS-off cross-build BUILT.

## T0-75 v1.0.0 Stage 3 size/offset limits (2026-12-21)
- `file_limits_tests` (24th test): near-UINT64_MAX DATA offset rejected INVALID_STATE; chunk > total LIMIT; META total > max_size LIMIT; zero-length async transfer publishes 0-byte file with empty SHA-256; sender file > max_size fails LIMIT pre-META; 5 GiB sparse sender rejected. Main/ASan/TSan 24/24, TLS-off 9/9, pure-C hash 9/9 PASS.

## T0-76 v1.0.0 Stage 4 IPv6/IPv4 discovery regression (2026-12-21)
- `discovery_tests`: 100-iteration pseudo-random IPv6 datagram sweep (no crash, no false peers), two IPv6 peers + duplicate updates, 3 repeated discovery start/stop cycles on same port with IPv4 SNPD injection, invalid discovery config rejection. Existing IPv4 TTL/dedupe/malformed tests retained. Main/ASan/TSan 24/24, TLS-off 9/9 PASS.

## T0-77 v1.0.0 Stage 6 bounded fuzz test (2026-12-21)
- `fuzz_bounded_tests` (25th test): 20k frame decode/re-encode, 20k random filename validation + exhaustive 256-byte-range positions, 5k SHA-256 hex decoder sweep, status strings. Main/ASan/TSan 25/25, TLS-off 10/10, pure-C hash 10/10 PASS.
