# Changes

## 0.1.0 (uncommitted working tree at time of writing)
- Added public header include/secnet/secnet.h (opaque context, status/state/event enums, config, lifecycle API).
- Added internal header and core implementation src/core/context.c, src/core/error.c.
- Added CMakeLists.txt, unit test, docs, and `.circular/` records.
- No dependencies added. No existing files modified except none (LICENSE/.gitignore untouched).
- Added secnet_listen/listener_accept/listener_close, secnet_connect, secnet_connection_send/recv/state/close.
- Added secnet_frame_encode/secnet_frame_decode and endpoint/frame types to public header.
- Added src/transport/{connection.c,frame.c,socket_posix.c,socket_windows.c}.
- Added tests/integration/test_tcp.c.

- Added secnet_connection_send_async, secnet_operation_cancel, secnet_context_poll.
- Added secnet_connection_send_frame, secnet_connection_recv_frame.
- Added max_queued_bytes to secnet_config_t.
- Internal: connection registry, operation queue, deadline tracking, magic cookies.
- Added tests/integration/test_async.c.

- T-007 TLS 1.3: added src/transport/tls.c, public TLS config/context/connection TLS APIs, CMake OpenSSL 3 discovery, tests/certs test fixtures, tests/integration/test_tls.c.
- Fixed default max_queued_bytes (4 MiB) and reentrant close use-after-free in secnet_connection_close.

- Stage 1 Core Stabilization: `secnet_destroy` now cleans up all listeners and connections via `ctx_cleanup_all`.
- Added `tests/unit/test_cleanup.c` for resource cleanup verification.
- Fixed cleanup test to run only with TLS enabled.

- Stage 2: Added Peer/Session API and implementation (src/core/peer.c, public header).
- Fixed cleanup order: connections -> sessions -> peers -> listeners.
- Fixed peer_destroy force-cleanup.
- Added tests/unit/test_peer_session.c.

- Stage 3: Added Public Transfer API to include/secnet/secnet.h (secnet_transfer_t, secnet_transfer_info_t, secnet_transfer_state_t, secnet_transfer_role_t, create/destroy/get_info/send/recv/cancel/pause/resume).
- Added src/core/transfer.c: framed DATA (flags 0x01, payload = [seq:u32be][data]) and ACK (flags 0x02, payload = [seq:u32be]) messages over existing secnet_connection_send_frame/recv_frame; chunked send with synchronous ACK, sequence validation, bounded chunk <= 1 MiB, total size limit 64 GiB, progress callbacks, cancellation/pause/resume.
- Added transfer registry in ctx (src/internal/secnet_internal.h, src/core/peer.c) and transfers cleanup in secnet_destroy.
- Fixed session establish callback lifetime (moved callback to session fields, removed heap wrapper), restored secnet_session_close definition, allowed session destroy for ESTABLISHED/CLOSED/FAILED (blocks only ESTABLISHING).
- Added tests/unit/test_transfer.c: forked sender + parent receiver over TLS 1.3, 1024 bytes in 256-byte chunks, ACK/sequence/memcmp verification.
- Removed all debug fprintf instrumentation from src/ and tests.

- Stage 4: Added file transfer public API to include/secnet/secnet.h: secnet_file_transfer_t, secnet_file_config_t, secnet_file_info_t, secnet_file_role_t, secnet_file_* functions, SECNET_ERR_EXISTS.
- Added src/core/file.c: framed file protocol (META 0x03 [name_len:u16][total:u64][name], RESUME 0x04 [offset:u64], DATA 0x05 [offset:u64][bytes], FIN 0x06 [total:u64], ERR 0x07 [code:u32]).
  Sender reads by absolute offset, receiver writes .part temp file, supports resume from existing .part, validates filenames (rejects path separators/control/./..), rejects overwrite with SECNET_ERR_EXISTS, enforces max_size, bounded chunk buffers.
- Added registry + cleanup for file transfers (ctx->file_transfers); added error string.
- Added tests/unit/test_file.c: forked TLS sender/receiver, 1024-byte file in 256-byte chunks, content verify, overwrite rejection.

- Stage 5: Added LAN discovery public API to include/secnet/secnet.h: secnet_discovery_t, secnet_discovery_config_t (discovery_port/service_port/peer_id/interval/ttl/enable_broadcast), secnet_discovered_peer_t, secnet_discovery_cb, start/poll/announce/get_peers/stop, config_init.
- Added UDP helpers to socket abstraction: secnet_sock_udp_open (IPv4 broadcast, REUSEADDR, SO_BROADCAST, non-blocking), udp_send (sendto IPv4), udp_recv (recvfrom with poll + timeout + sender ip/port) in socket_posix.c and socket_windows.c.
- Added src/core/discovery.c: minimal announcement "SNPD" + version(1) + flags(1) + service_port(u16be) + peer_id_len(1) + peer_id; validates length/version/name, ignores self announcements, dedupes by peer_id, TTL expiry (peer_ttl_ms), max 64 peers, callback with is_new flag; periodic announce via poll.
- Added discovery registry + cleanup (ctx->discoveries).
- Added tests/unit/test_discovery.c: two contexts on loopback UDP discovery port, mutual discovery, endpoint/service port and peer id checks.

- Stage 6: Added relay boundary public API to include/secnet/secnet.h: secnet_relay_t, secnet_relay_config_t, secnet_relay_config_init/start/poll/stop, secnet_connection_connect_relay; constants SECNET_RELAY_ROOM_MAX=32, SECNET_RELAY_MAX_PAIRS=16.
- Added src/core/relay.c: pairing relay server that accepts two TCP connections per room (handshake "SNRL" + len + room id), pairs them, and forwards opaque bytes in both directions with bounded 64 KiB per-half buffers and non-blocking polling; never inspects plaintext.
- Added relay registry + cleanup (ctx->relays).
- Added tests/unit/test_relay.c: two relay clients in same room exchange bytes in both directions through relay loopback.
- Added .circular/DECISIONS.md with D-001 documenting NAT/relay boundary and deferred STUN/ICE/TURN.

- Stage 7: TLS hardening + optional mutual TLS:
  - Extended secnet_tls_config_t with require_client_cert and pinned_fingerprint (SHA-256 hex, lowercase, 64 chars).
  - Client mode accepts optional cert_file/key_file to present client certificate; validates cert/key pair.
  - Server mode with require_client_cert loads ca_file/ca_path and sets SSL_VERIFY_PEER|SSL_VERIFY_FAIL_IF_NO_PEER_CERT; otherwise unchanged SSL_VERIFY_NONE behavior (backward compatible).
  - Certificate fingerprint: SHA-256 of peer certificate captured on handshake completion; optional pin comparison enforced on handshake (mismatch -> SECNET_ERR_AUTH); exposed via secnet_connection_tls_peer_fingerprint.
  - tests/certs/gen_certs.sh generates client.pem/client.key (clientAuth EKU).
  - Added tests/unit/test_mtls.c: valid mTLS handshake, fingerprint match/mismatch, server-requires-cert with no client cert fails server side, backward-compatible no-client-cert handshake, invalid pin/config rejection.

- Stage 8: Cross-platform portability:
  - CMake now links ws2_32 PUBLIC on secnet and secnet_shared under WIN32 (fixed Windows DLL link failure).
  - socket_posix.c: uses MSG_NOSIGNAL when available else 0, and sets SO_NOSIGPIPE when available (macOS/BSD) to prevent SIGPIPE.
  - Cross-compiled Windows x86_64 (MinGW, TLS off) static+shared OK; aarch64 Linux (TLS off) static+shared OK; full non-TLS sources compile clean under MinGW with -Wall -Wextra -Wpedantic -Werror.
  - Added docs/PLATFORM_SUPPORT.md with honest CONFIGURED/BUILT/TESTED/VERIFIED status matrix.
  - Windows OpenSSL 3 headers unavailable on build host => Windows TLS build NOT VERIFIED.

- Stage 9: Public API & integration readiness:
  - CMake package export: cmake/secnetConfig.cmake.in + configure_package_config_file + secnetConfigVersion.cmake; find_package(secnet) now discovers secnet::secnet (and OpenSSL dependency when TLS enabled) from installed prefix.
  - Added examples/consumer/main.c + examples/consumer/CMakeLists.txt: independent external C app using only <secnet/secnet.h> and secnet::secnet, performs forked TLS 1.3 session establish + generic transfer; verified build and run against installed library.
  - Added examples/README.md (API walkthrough with public symbols) and docs/THREADING.md (single-threaded per Context contract, callback/reentrancy/ownership rules).
  - README.md updated to reflect actual implemented capabilities and limitations.

- Stage 10: Delivery infrastructure:
  - Added .github/workflows/ci.yml: Linux (TLS on/off/sanitizer builds + tests + install + external consumer) and MinGW cross-build job (TLS off).
  - Updated README.md.fa to match implemented capabilities; updated CHANGELOG.md and docs/API_SPECIFICATION.md.
  - Documented installation/consumer flow and platform matrix in docs/PLATFORM_SUPPORT.md.
  - Version remains 0.1.0 UNRELEASED (no release created; release criteria not all verified: no Windows/macOS/mobile runtime, no TSan/benchmarks, real LAN/WAN untested).

- Post-Stage-10 lifecycle fixes:
  - secnet_session_close now transitions session CLOSING -> CLOSED via session_close_cb when TLS shutdown completes, and invokes the caller callback with the shutdown status.
  - secnet_session_destroy rejects CLOSING sessions (in addition to ESTABLISHING) to avoid dangling close callbacks; context teardown force-destroys sessions via secnet_session_destroy_internal.
  - secnet_peer_destroy rejects destruction while a session referencing the peer is ESTABLISHING/CLOSING, and removes any remaining sessions referencing the peer to prevent dangling session->peer pointers.
  - Added tests/unit/test_session_close.c verifying close state transition, double-destroy rejection, and peer/session cleanup.

- Additional lifecycle fixes:
  - secnet_connection_close now detaches any peers referencing the connection (peer->conn=NULL, DISCONNECTED, clears auth/fingerprint) before freeing, avoiding dangling peer->conn handles.
  - secnet_connection_close NULL-guards queued op callbacks.
  - secnet_session_destroy refuses while any transfer or file transfer still references the session, preventing dangling session pointers.

- Defect review fixes (post-Stage-10):
  - secnet_operation_cancel: NULL-guard callback; cancelling a TLS handshake now frees the attached TLS object (previously left conn->tls set, blocking future TLS/session use).
  - Relay poll now waits for write-readiness when a paired peer's buffer is full (previously only read-ready fds were watched, stalling forwarding on backpressure); also waits on listener when no clients are connected instead of spinning to timeout.
  - Discovery announce respects enable_broadcast (does not broadcast when disabled).

- Peer authentication state binding on session establish:
  - Successful session establish now marks the peer authenticated (SECNET_PEER_AUTHENTICATED) only when a peer certificate fingerprint was captured from TLS; stores SHA-256 fingerprint in peer->cert_fingerprint.
  - If no peer certificate is presented (normal server-auth-only connection on server side), peer remains unauthenticated (authenticated=0) rather than being falsely marked authenticated.
  - Failed establish clears authenticated flag.

- Frame size limit consistency: secnet_connection_send_frame now enforces payload+header <= max_message_size so send_frame succeeds whenever the underlying raw send capacity allows it (previously it accepted payload == max_message_size then failed LIMIT in secnet_connection_send).

- Transfer engine completeness:
  - Pause/resume now enforced: paused transfers reject send/recv with INVALID_STATE until resumed; pause is idempotent; resume requires paused state.
  - Receiver now handles duplicate chunks (seq < next_seq): re-acks the duplicate and returns SECNET_ERR_AGAIN with transfer returning to IDLE instead of failing the transfer.
  - secnet_transfer_destroy accepts any state (force cleanup safe for context teardown).

- Documentation accuracy: rewrote SECURITY.md (no longer claims "no network I/O exists"); updated docs/ROADMAP.md milestone statuses to match implementation and verification.

- Documentation accuracy: rewrote docs/ARCHITECTURE.md and docs/REQUIREMENTS.md to match implemented modules and honest PARTIAL/DEFERRED/NOT VERIFIED statuses.

- Static-analysis pass (GCC -fanalyzer + clang-tidy clang-analyzer/bugprone):
  - Fixed implicit unsigned-int multiplication widening in transfer/relay size computations.
  - File sender now rejects short reads (got != want) instead of silently shrinking the chunk; combined with controller checks this removes EOF/stream-state analyzer warnings.
  - No remaining high-signal analyzer findings (excluding style-only checks such as memcpy_s/signed-bitwise/reserved-identifier).

- Fixed string truncation bug in secnet_peer_get_info: strncpy with size-1 left cert_fingerprint (64 hex chars + NUL needs 65) unterminated; now uses memset+snprintf. Also hardened peer_id generation/copy with snprintf.
- Added TSan build verification: ctest under -fsanitize=thread passes 12/12 (fork-based tests; no multi-thread access tested).

- Stage B (API/ABI audit):
  - Verified 69/69 declared SECNET_API functions implemented in static/shared libs; C++ header compile check PASS.
  - Found 43 internal symbols exported from shared libraries; added -fvisibility=hidden (non-MSVC/non-WIN32) + SECNET_API visibility("default") on POSIX; shared lib now exports exactly 69 public symbols (Linux nm -D verified; MinGW build re-verified).
  - Added docs/ABI_POLICY.md (0.1.x compatibility rules, struct_size/abi_version extension pattern, enum stability, ABI bump checklist).
  - Expanded docs/API_SPECIFICATION.md with transfer/file/discovery/relay protocol details and lifecycle/callback semantics.
  - Consumer CMake uses find_package(secnet CONFIG REQUIRED); install+consumer re-verified PASS.

- Stage C (release engineering):
  - Fixed Release-mode test build: tests use assert() with side effects; added -UNDEBUG (/UNDEBUG for MSVC) when SECNET_BUILD_TESTS=ON so assertions stay active under NDEBUG. Release CTest now passes 12/12.
  - Verified static-only build (-DSECNET_BUILD_SHARED=OFF), Debug and Release builds/tests, install layout (header, static lib, shared lib + version symlinks, CMake config/version/targets).

- Stage D/F: real-world validation tooling + Securitor integration support:
  - Added tools/netcheck.c (public API only; TCP/TLS/mTLS session, generic transfer 64 KiB/4 KiB chunks, file transfer, discovery CLI) built with -DSECNET_BUILD_TOOLS=ON.
  - Verified single-host loopback and non-loopback interface (10.194.248.169) TLS/mTLS session+transfer+file, cert-verification negative rejection, and IPv4 broadcast discovery between two processes.
  - Documented absence of a second physical device and provided reproducible two-device procedure in docs/REAL_WORLD_VALIDATION.md.
  - Added docs/SECURITOR_INTEGRATION.md: requirement mapping, B-002 analysis (-Werror=stringop-truncation already fixed; neighbor-hang not reproducible; out-of-tree HEAD builds clean 12/12), read-only adapter compile/run verification (compiled=1 version=0.1.0), linkage guidance.
  - Added relocatable pkg-config (cmake/secnet.pc.in) with Requires.private openssl and Libs.private -lssl -lcrypto; installed to lib/pkgconfig.

- Stage H/I security review + release 0.1.0:
  - Fixed P1 file publish race: POSIX now uses link(temp, dest) for atomic no-overwrite publish (EEXIST -> SECNET_ERR_EXISTS), then unlink temp; Windows keeps check-then-rename (documented ponytail note).
  - Fixed peer_destroy dangling-session exposure: rejects when any transfer/file transfer references a session of the peer; regression assert added to test_transfer.c.
  - Added docs/SECURITY_REVIEW.md (severity-tagged findings) and RELEASE_CHECKLIST.md.
  - Updated README/CHANGELOG/ROADMAP to 0.1.0 release status. Annotated tag v0.1.0 created and pushed; GitHub source release published.

- Extended file-transfer validation (Stage D coverage): tests/unit/test_file.c now covers empty file, 300 KB file (64 KiB chunks), UTF-8 filename, duplicate destination rejection, resume from pre-seeded `.part`, non-directory destination rejection, missing source propagation, invalid sender filename rejection at create, and progress callbacks.

- Fixed SIGPIPE crash (P1): OpenSSL socket BIO writes via plain send() without MSG_NOSIGNAL; when the peer disappeared mid-TLS/file transfer the client process was killed by SIGPIPE (exit 141). Added Linux per-thread SIGPIPE guard (sigprocmask block + sigtimedwait consume when not previously pending) around SSL_do_handshake/SSL_write/SSL_read/SSL_shutdown in src/transport/tls.c; macOS uses existing SO_NOSIGPIPE; Windows unaffected.
- Verified interruption: killing server mid-file-transfer now yields client `file send failed: 8` (SECNET_ERR_IO), exit 1, no signal death.
- Added `--slow-ms` option to tools/netcheck.c for reproducible interrupted-transfer testing.

- Added tests/unit/test_sigpipe.c + CMake target sigpipe_tests: after abruptly destroying server-side connection, repeated TLS sends must return an error without terminating the process.

- Release 0.1.1 (patch): version bumped consistently (header macros, CMake project, package config, pkg-config, docs); CHANGELOG entry; test_core version check uses SECNET_VERSION_STRING macro. Includes SIGPIPE fix (P1), atomic link-based file publish, peer-destroy transfer guard, 13 tests, pkg-config, netcheck, ABI/security/integration docs.

- Added tests/unit/test_relay_tls.c: end-to-end TLS 1.3 handshake and framed data exchange through the opaque relay pairing (same room), verifying relay never terminates TLS and forwarding is bidirectional; client peer authentication fingerprint captured.

- Additional validation coverage:
  - discovery_tests: added duplicate-announcement suppression check and TTL expiry check (peer removed after peer_ttl_ms without announcements).
  - Added tests/unit/test_transfer_dup.c: sender injects duplicate DATA frame; receiver re-ACKs and returns SECNET_ERR_AGAIN, transfer continues to completion with correct content.

- Mission 0.2.0 (Phase B/C/E):
  - File integrity: SHA-256 via OpenSSL EVP in src/core/hash.c; sender FIN carries 32-byte digest; receiver verifies after resume-aware hashing; expected_sha256 pin -> SECNET_ERR_INTEGRITY; info.sha256 exposed. ABI bumped to 2.
  - Authenticated relay: auth_secret + secnet_connection_connect_relay_auth with SNRA + HMAC-SHA256 tag; rejects wrong secret and legacy clients when auth enabled.
  - secnet CLI executable (cli/main.c) with version/interfaces/listen/connect/discover/relay; installed to bindir; verified via local TLS session, message, file sha256 match, discovery and relay auth.
  - File sender reports IO/LIMIT errors to peer before META; receiver handles ERR frames in META and data loops.
  - CMake: OpenSSL Crypto required even without TLS; CLI target added; sanitizer propagation fix for CLI.

- Portability: added pure-C SHA-256/HMAC fallback (FIPS 180-4, verified vectors
  ba7816bf... and f7bc83f4...) used when OpenSSL is absent; TLS-off build uses
  OpenSSL Crypto when present else fallback; MinGW Windows and aarch64 cross-builds
  now build library + secnet.exe/secnet cleanly (CLI Windows sleep via Sleep()).
- Fixed project version to 0.2.0 (installed .so.0.2.0) and TLS-off CLI feature list
  no longer advertises tls13/mtls.
- Added docs/PROTOCOL.md; API spec updated for integrity and relay auth.
- Verification: main 15/15, ASan 15/15, TSan 15/15, TLS-off 6/6, install (bin/secnet,
  libsecnet.so.0.2.0, pkg-config, CMake config), external consumer, MinGW, aarch64.

- Release 0.2.0: annotated tag v0.2.0 pushed; GitHub source release published; 70 exported SECNET_API symbols.

- CLI relay scenario: `secnet listen/connect --relay HOST --relay-port N --room R [--relay-auth SECRET]` connects through the pairing relay (authenticated or legacy); verified TLS 1.3 session + message exchange through relay CLI with room secret.

- Docs updated for 0.2.0: SECURITY, API_SPECIFICATION, SECURITY_REVIEW, SECURITOR_INTEGRATION, DECISIONS now describe SHA-256 file integrity and optional authenticated relay rooms instead of the old unauthenticated/no-hash limitations.

- Added permanent Circular inventory records: BACKLOG.md, RISKS.md, VERIFICATION.md, NEXT.md.
- Added public messaging API: secnet_connection_send_message/recv_message (flag 0x10), used by CLI and tests; docs updated (API_SPECIFICATION, PROTOCOL, README).

- Release 0.2.1: version bump across header/CMake/pkg-config/docs; includes messaging API, CLI relay path, inventory records.

- Defect fixes (permanent cycle):
  - secnet_context_poll no longer caps wait set at 64 sockets; allocates up to ctx->config.max_connections (max 4096) so wakeups work when max_connections > 64.
  - Receiver removes corrupt .part on SHA-256/pin integrity failure so a retry does not resume corrupted bytes (file_tests asserts no pin.bin/.part remains).
  - Pure-C HMAC-SHA256 fallback now hashes keys longer than the 64-byte block per RFC 2104 (matches OpenSSL/hashlib vector 4444a626...).

- CLI fix: `listen` and `connect` no longer always consume a message frame; receiving is opt-in via `--expect-message` (previously a file-only transfer failed because listen swallowed the file META frame as an invalid message). Verified 8 MiB TLS file transfer at 14.4 MiB/s with matching SHA-256.

- Real-world resume validation: 200 MiB file interrupted via receiver SIGKILL at 121 MB; restart resumed from `.part`, completed, final SHA-256 matched source, `.part` removed. Loopback throughput measured ~14.4 MiB/s (8 MiB, 64 KiB chunks).

- Relay resource bound: unpaired handshake/waiting halves now expire after 30 s (created_ms tracked per half), preventing idle slots from exhausting max_pairs.
- Install rules now install README, CHANGELOG, SECURITY, LICENSE and docs/ into share/doc/secnet.

- Socket wait-set cap removed: secnet_sock_wait_any now uses a dynamically allocated pollfd/WSAPOLLFD array (up to 4096), so contexts with max_connections > 64 get full readiness coverage.

- Input validation: CLI numeric options use strict strtol parsing (strtol range 1..65535 / 1..3600; invalid options return exit code 2) instead of atoi.
- File hashing pre-pass checks ferror() on read end, reporting SECNET_ERR_IO instead of hashing truncated data.
- Relay buffer macro widened to size_t; filtered clang-tidy clean (remaining file.c stream warnings are false positives on successful fread==0 EOF path).

- File-receive symlink/TOCTOU hardening (POSIX): receiver opens destination directory with O_DIRECTORY, checks destination via fstatat(AT_SYMLINK_NOFOLLOW), opens `<name>.part` via openat(O_NOFOLLOW) and requires regular file (rejects symlinked .part as SECNET_ERR_IO), publishes via linkat/unlinkat. Symlink `.part` attack test added (victim unchanged, no output file).

- CLI secret hygiene: `--auth-env VAR` (relay) and `--relay-auth-env VAR` (listen/connect) read the relay shared secret from the environment instead of argv; missing variable exits 2; verified no secret appears in logs.

- Frame integrity fail-closed: secnet_connection_recv_frame marks the connection SECNET_CONN_FAILED when the stream is desynchronised (bad header/version, declared length over max_message_size or caller cap, timeout after partial header/payload, socket error after bytes read). Timeout with zero header bytes keeps the connection OPEN. Added tests/unit/test_frame_errors.c covering idle-timeout-open, bad version, oversized length, and partial-header timeout.

- CLI signal responsiveness: `secnet listen` accept loop now polls in 200 ms slices and exits cleanly (exit 0) on SIGINT/SIGTERM instead of blocking for the full --seconds timeout. Local monotonic clock helper (GetTickCount64 on Windows).

- Concurrency guard: a session now allows only one active transfer or file transfer at a time (`secnet_session_is_busy`); creating a second active transfer returns SECNET_ERR_INVALID_STATE, preventing interleaved frames on one session. Completed/failed/cancelled transfers do not block new ones. Regression assert in transfer_tests.

- Docs: added docs/CLI_REFERENCE.md (all commands, options, exit codes, secret hygiene, examples) and docs/TROUBLESHOOTING.md; README doc index updated.

- Lifecycle fix: closing a connection now transitions sessions referencing its peer from ESTABLISHED to CLOSED, so callers and `secnet_session_establish` never observe a session claiming ESTABLISHED with no connection. Regression asserted in session_close_tests (close without prior session_close).

- Tag v0.2.11 pushed (commit 449345c); GitHub release notes publish blocked by repeated API connection resets (see BLOCKERS.md).

- API robustness: secnet_peer_set_connection rejects a connection from a different Context (SECNET_ERR_INVALID_ARGUMENT) and allows replacing a pointer whose previous connection is already CLOSED/FAILED (SECNET_ERR_INVALID_STATE only while the existing connection is still live).

- CLI discover: prints each newly discovered peer once via the discovery callback (previously repeated every 100 ms poll tick); dedupe/TTL still handled by the library registry.

- Relay validation: multi-pair isolation test in relay_tests (4 clients in one room -> 2 isolated pairs; third client cannot receive pair-1 traffic; remaining two clients pair with each other).

- Discovery poll: wait timeout now bounded by the next scheduled announcement, so periodic announcements remain on schedule even with long poll timeouts. README status wording corrected.

- Relay validation: capacity enforcement test (max_pairs=1; third client is closed by the relay; the established pair keeps working).

- File transfer lifecycle: secnet_file_run now refuses re-entry after a failed or cancelled run (previously only completed was blocked), preventing further protocol reads/writes on a desynchronised session. Asserted for sender/receiver failure scenarios in file_tests.

- Validation (no code change): relay auth rejects wrong-secret and legacy clients cleanly; sender SIGKILL mid 200 MB transfer leaves resumable `.part`, receiver exits with SECNET_ERR_IO error message, restart resumes and matches source SHA-256.

- Relay validation: added backpressure scenario (writer blocked when receiver does not read; draining delivers all bytes in order with no loss after resume).

- Transfer lifecycle: secnet_transfer_send/recv now mark the transfer FAILED (and report progress) when the session/connection is no longer established, instead of returning INVALID_STATE while leaving the old state. Asserted in transfer_tests (connection closed with an unfinished receiver transfer -> FAILED).

- File-transfer lifecycle: secnet_file_run now marks the descriptor failed when the session is not ESTABLISHED or the connection is unavailable (previously returned INVALID_STATE leaving terminal state unset). secnet_file_cancel rejects completed/failed descriptors (SECNET_ERR_INVALID_STATE) and is idempotent when already cancelled.

- Added .circular/RELEASES.md (release ledger v0.1.0..v0.2.20) and .circular/context.json (machine-readable state for handoff).

- Relay poll contract fix: secnet_relay_poll(relay, 0) is now truly non-blocking (one work pass) and bounded timeouts stop once the deadline elapses, even while traffic flows (previously the loop only exited when a pass had no work, so timeout 0 or bounded timeout could hang under continuous traffic). Regression test added.

- Negative-input validation: discovery_tests now sends malformed SNPD packets (garbage, truncated header, wrong version, zero/oversize name length, embedded NUL, self id) and verifies none register a peer; a valid raw packet is still accepted.

- Poll contract audit (v0.2.23): secnet_discovery_poll(d, 0) is now truly non-blocking (previously forced a 1 ms wait when the next announce was in the future); unified poll contracts documented in API_SPECIFICATION (context_poll, relay_poll, discovery_poll, timeout/zero semantics). New poll_tests verifies context_poll(0), discovery_poll(0) timing, queued datagram ingestion with timeout 0, and positive timeout behaviour.
- Callback reentrancy fix: transfers now track callback depth (in_callback); secnet_transfer_destroy from inside a progress callback returns SECNET_ERR_INVALID_STATE (avoids UAF); secnet_transfer_cancel/pause issued from a progress callback are honoured by send/recv (return SECNET_ERR_CANCELLED / SECNET_ERR_AGAIN instead of continuing and overwriting state); cancel from inside a callback does not recursively re-notify. New reentrancy_tests covers destroy rejection + cancel from callback.

- P0 fix: operation callbacks were invoked after the operation object was freed (complete_op/cancel/flush_ops/connection close), so calling the documented `secnet_operation_cancel` from a callback was a heap-use-after-free (confirmed under ASan). Callbacks now run while the operation object is still valid and the object is freed afterwards; cancel during the callback is a no-op (state already terminal). New `op_cancel_tests` regression; lifetime contract documented in THREADING.md and API_SPECIFICATION.
- Relay malformed-handshake validation: relay_tests now send bad magic, empty/overlong room, truncated tag (authentication), wrong tag, and garbage handshakes; all rejected and a valid authenticated pair still works afterwards.

- File-transfer callback reentrancy: file progress callbacks now track callback depth; secnet_file_destroy from inside a progress callback returns SECNET_ERR_INVALID_STATE (prevents UAF). _file_cancel from a progress callback is already honoured by the sender/receiver chunk loop (verified in reentrancy_tests).
- Relay protocol robustness: relay_tests send malformed handshakes (bad magic, zero/overlong room, truncated and wrong SNRA tag, garbage) plus 60 deterministic pseudo-random handshake buffers; all rejected, and a valid authenticated pair still works afterwards.

- Fuzz-style parser sweeps (deterministic, bounded): discovery_tests sends 200 pseudo-random datagrams (invalid version) and verifies no crash/false peers; frame_errors_tests sends 40 pseudo-random valid-version frame headers/payloads and verifies protocol errors are handled without crash. Both run under ASan/UBSan/TSan cleanly.

- Documentation consistency pass (Stage H): docs/ABI_POLICY.md symbol count updated to 72; stale test counts fixed in REAL_WORLD_VALIDATION/RELEASE_CHECKLIST/SECURITOR_INTEGRATION; PLATFORM_SUPPORT status wording; STATE.md and NEXT_AGENT.md refreshed to 0.2.26 state (removed stale 0.1/0.2.x limitations). Verified 72/72 declared symbols implemented and exported, no extra exports; C and C++ external consumers run against installed lib.

- v0.3.0: IPv6 discovery (dual-stack UDP + IPv6 loopback/multicast announce, poll over both), async file-transfer API (state machine, pause/resume, poll-driven) with file_async_tests; helpers in file.c exposed for reuse; exported symbols 77.

- IPv6 discovery hardening: interface selection now prefers an UP multicast-capable non-loopback IPv6 interface (joins ff02::1 there and on loopback); IPv6 link-local rx addresses include zone suffix (`%ifname` / `%scopeid`) so link-local endpoints are usable. Verified real IPv6 multicast discovery across two processes on the host's Wi-Fi interface.
- Added 16 MiB async file-transfer test (64 KiB chunks; 0.216 s; byte-equal; ASan clean) -> 21 tests.

- Async file-transfer interruption/resume validated: receiver cancels mid-transfer (CANCELLED, `.part` kept, no publish), new async transfer resumes from `.part` to COMPLETED with byte-equal result (4 MiB, 256 KiB retained). New file_async_resume_tests (22 tests).

## Stage 1 — async META/FIN-stage completion (working toward 1.0.0)
- `src/core/file_async.c`: one bounded step per `poll_async`; persistent partial-frame buffering in `async_fill`/`async_take_frame`; cancel checked before and after every step and in all non-terminal states; pause/resume saves and restores the exact state (NEGOTIATING/ACTIVE/VERIFYING); sender DATA buffer self-copy fixed; receiver publication guarded against repeated VERIFYING execution; failed final ACK after successful publication no longer turns COMPLETED into FAILED; receiver setup failures send ERR and fail; META payload length must match `name_len + 10`; stale `.part` larger than total rejected and removed.
- `tests/unit/test_file_async_failures.c`: new focused META/FIN failure regression suite.
- Docs: async lifecycle invariants, ownership, callback and failure semantics in API_SPECIFICATION.md and PROTOCOL.md.
- Verified: main 23/23, ASan/UBSan 23/23, TSan 23/23, TLS-off 9/9.

## Stage 2 — Windows filesystem publication security
- `src/core/file.c`: Windows helpers use `CreateFileW`, `GetFinalPathNameByHandleW`, `SetFileInformationByHandle` (atomic no-overwrite rename, reparse-point rejection, handle containment); blocking and async receivers now share the same helpers on all platforms. POSIX dir open uses `O_NOFOLLOW`.
- `tests/unit/test_file_win_publish.c` + CMake WIN32 target; ran under Wine (PASS) with symlink/junction checks conditional where Wine hides reparse attributes.
- `CMakeLists.txt`: `SECNET_HASH_USE_OPENSSL` option (OFF for cross builds) to prevent host OpenSSL include leak on cross-compiled TLS-off builds.
- Docs: PROTOCOL.md, PLATFORM_SUPPORT.md, SECURITY_REVIEW.md updated.

## Stage 3 — large-file and transfer robustness
- Overflow-safe chunk offset/total arithmetic in blocking and async receivers.
- tests/unit/test_file_limits.c: offset overflow, oversize chunk, max_size limit, zero-length async completion, sender >max_size rejection including >4 GiB sparse file.
- docs/PROTOCOL.md: size/offset arithmetic contract.
## Stage 4 — IPv6 and transport regression
- tests/unit/test_discovery.c: IPv6 malformed packet sweep, multi-peer IPv6 dedupe, repeated start/stop cycles, invalid configuration rejection.
- docs/API_SPECIFICATION.md: expanded discovery IPv6/interface/scope behavior and limitations.

## Stage 5 — API/ABI and cross-platform validation
- Verified 77 API symbols declared/exported, ABI 2 unchanged; external C (shared/static/pkg-config) and new external C++ consumer pass.
- examples/consumer_cpp added; ABI_POLICY updated; CI extended (C++ consumer, pure-C hash, TSan, aarch64 cross, Windows Wine, API check).

## Stage 6 — security, fuzzing and CI
- `tests/unit/test_fuzz_bounded.c` deterministic fuzz tests; libFuzzer harnesses under `tests/fuzz/` with `SECNET_BUILD_FUZZ`; CI fuzz job; docs updated.

## Stage 7 — documentation and release candidate
- Version 1.0.0; README EN/FA, CHANGELOG, RELEASE_CHECKLIST, SECURITY, ABI_POLICY, API/PROTOCOL/PLATFORM/THREADING/VALIDATION docs updated; compatibility and limitation notes.

## v1.0.1 patch release
- Post-v1.0.0 fixes: macOS portability (OpenSSL include propagation, Darwin macros, getifaddrs loopback, CLI interfaces, tests enabled), Windows test portability (CMake cert generation, portable_integration, 5 TLS tests, port scan widening), TLS server_name OOB fix, blocking sender cancel at last chunk, blocking META length parity, relay test partial-send fix, CI SHA-256 checkout/object-format fix, macOS/Windows/Android CI jobs, features example, ADR D-002.
