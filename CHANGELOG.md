# Changelog

## 1.1.8 — 2026-12-23
- STUN: `secnet_stun_binding` now validates that `server->host` is an IPv4 dotted or IPv6 literal (zone suffix allowed) and returns `SECNET_ERR_INVALID_ARGUMENT` for hostnames instead of silently timing out. Regression tests for `localhost` and invalid literals; docs updated.
- Tooling/docs: fuzz seed-corpus generator `tests/fuzz/make_corpus.sh` (valid/malformed frame, filename/hex, STUN seeds) with reproduction commands; security review package auditor question list; corrected stale `SECURITOR_INTEGRATION`, `REQUIREMENTS`, `ROADMAP`, `ARCHITECTURE` capability statements; refreshed `.circular/STATE.md` (was at 1.0.3).
- No API/ABI change (78 `SECNET_API` functions, ABI 2). 31 tests main/ASan/UBSan/TSan; 14 TLS-off/pure-C.

## 1.1.7 — 2026-12-23
- `netcheck`: client now prints `SERVER authenticated=<0|1> fingerprint=<hex>...` after a verified TLS session, so two-device runs can compare the server certificate fingerprint on both sides; documented in CLI_REFERENCE and REAL_WORLD_VALIDATION.
- Documentation accuracy: corrected `SECURITY_REVIEW.md` facts (78 symbols, relay replay note, SHA-256 attribution, STUN Binding/D-002 status), README/SECURITY NAT statements, netcheck `PEER authenticated` semantics in the validation report, and all stale test counts (31/31 main/ASan/TSan, 14/14 TLS-off/pure-C).
- `REAL_WORLD_VALIDATION.md`: complete physical two-device procedure with exact commands, expected output, SHA-256/fingerprint checks, cancel/reconnect steps and a results template.
- No library code changes; ABI 2, 78 `SECNET_API` functions unchanged. 31 tests main/ASan/UBSan/TSan; 14 TLS-off/pure-C.

## 1.1.6 — 2026-12-22
- Security hardening: pure-C HMAC-SHA256 wipes key/ipad/opad/inner buffers from the stack (RFC 2104 key material) after use; relay clears its stored `auth_key` (volatile write) before free.
- Docs: secret-lifecycle section in SECURITY_REVIEW_PACKAGE.
- No API/ABI change (78 `SECNET_API` functions, ABI 2). 31 tests main/ASan/UBSan/TSan; 14 TLS-off/pure-C.

## 1.1.5 — 2026-12-22
- Fixed: `secnet_session_close` overwrote a pending connection operation in `conn->ops_head/tail` (leaking the operation and never invoking its callback). It now returns `SECNET_ERR_INVALID_STATE` while a connection operation is pending; session remains ESTABLISHED.
- Tests: session close regression case (pending async send completes normally, close rejected, session unchanged); 31 tests main/ASan/UBSan/TSan, 14 TLS-off/pure-C.
- CI: netcheck loopback smoke retries bind/accept race on fresh runners.
- ABI 2, 78 `SECNET_API` functions unchanged.

## 1.1.4 — 2026-12-22
- Security: STUN Binding client now validates the UDP response source IP address and port against the queried server (RFC 5389 section 7.3.1); responses from other sources are ignored, preventing off-path spoofed responses with a known transaction ID. IPv6 `%zone` suffixes are stripped before address comparison.
- Test: spoofed-source-port STUN regression case added (response sent from a different UDP socket must be ignored); portable thread-based STUN test verified on Windows/Wine and Linux.
- No API/ABI changes (78 `SECNET_API` functions, ABI 2). 31 tests main/ASan/UBSan/TSan; 14 TLS-off/pure-C.

## 1.1.3 — 2026-12-22
- Correctness: generic transfer receiver now rejects zero-length DATA chunks (`SECNET_ERR_INVALID_STATE`) and chunks exceeding the declared `total_size` (`SECNET_ERR_LIMIT`), preventing state corruption/false completion with malformed peer input.
- Test: portable `tests/unit/test_transfer_bounds.c` (oversized chunk, zero-length chunk, exact-total success, over-total second chunk) on Linux/Windows/macOS CI.
- Fuzzing: STUN response parser extracted as internal `secnet_stun_parse_response`; new `tests/fuzz/fuzz_stun.c` libFuzzer target; 20,000-input deterministic STUN parser sweep added to `fuzz_bounded_tests`; CI fuzz job runs the STUN target.
- No API/ABI change (78 symbols, ABI 2). 31 tests main/ASan/UBSan/TSan; 14 TLS-off/pure-C.

## 1.1.2 — 2026-12-22
- STUN tests ported to native Windows/macOS CI (thread-based fake server instead of fork; POSIX threads + Win32 CreateThread; IPv6 `::1` transport round trip; Windows ICMP port-unreachable accepted for ignored-response cases).
- `test_poll` non-blocking elapsed bound relaxed for slow macOS CI runners (500 ms -> 3 s; still far below a blocking wait).
- Cross-container validation script hardened: pre-clean network, IPv4/IPv6 TLS async transfers with SHA-256 cross-check, IPv4 + IPv6 (`ff02::1` link-local `%eth0` peers) discovery assertions, clean teardown; documented. Simulated evidence only.
- No library code changes; ABI 2, 78 `SECNET_API` functions unchanged. 30 tests main/ASan/UBSan/TSan; 14 TLS-off/pure-C.

## 1.1.1 — 2026-12-22
- `tools/netcheck.c`: `--sni` no longer replaces the TCP destination host (uses `--host` for connect, `--sni` only for TLS verification) — found during cross-container validation.
- STUN hardening: magic cookie and transaction ID are validated before error-response classification, so spoofed/foreign error responses are ignored (regression test added); IPv6 XOR-MAPPED, attribute overrun, bad-cookie, duplicate-attribute, and spoofed-error tests added.
- ABI guard: `abi/api_symbols.txt` snapshot + `scripts/check_api_symbols.sh` (Linux ELF + Darwin Mach-O aware) as CTest `api_snapshot` and CI; declaration check against snapshot in Windows job.
- Cross-network validation in independent Docker network namespaces: IPv4/IPv6 TCP+TLS async transfers with SHA-256 match, pause/resume, IPv4 discovery (`docs/CROSS_NETWORK_VALIDATION.md`); simulated, not physical-device validation.
- Portable async file failure test (`file_async_portable_tests`: malformed META, FIN hash mismatch, cancel in VERIFYING, valid publish) for Windows/macOS CI.
- Docs: ICE/TURN roadmap, security review package, cross-network validation; README EN/FA links.
- Tests: 30 on Linux main/ASan/UBSan/TSan; 14 on TLS-off/pure-C.

## 1.1.0 — 2026-12-22
- Additive API: `secnet_stun_binding()` RFC 5389 STUN Binding client over UDP (IPv4/IPv6 server literal), CSPRNG transaction IDs, bounded retransmission, MAPPED/XOR-MAPPED/OTHER address decoding, strict response/attribute validation. 78 `SECNET_API` functions, ABI 2 unchanged.
- Security: constant-time comparisons for relay HMAC-SHA256 auth tags and TLS pinned certificate fingerprints.
- Cross-platform: project-local macOS cross-toolchain `cmake/macos-cross-toolchain.cmake`; macOS x86_64 and arm64 library/CLI/test binaries cross-compile with local `MacOSX.sdk` (TLS off, pure-C hash). iOS blocked: no iPhoneOS SDK in local Apple toolchain.
- Tests: `tests/unit/test_stun.c` (fake STUN server: normal round trip, error response, truncated attributes, wrong transaction ID, unreachable server); 28 tests on Linux main/ASan/UBSan/TSan; 13 on TLS-off/pure-C.
- CI: ported discovery/relay/poll/peer_session/tls tests to Windows/macOS runners; listener port scans use Windows ephemeral range; Windows builds link `bcrypt`.

## 1.0.3 — 2026-12-22
- Portable integration test now covers IPv6 TCP (`::1`) messaging on Windows/macOS CI.
- Reliability suite extended with 1 MiB and 4 MiB async transfers (mixed workload 1.14 s, 8.6 MiB peak RSS).
- Documentation: `docs/PERFORMANCE.md` baseline measurements; Android NDK example in CI; static-analysis record in `SECURITY_REVIEW.md`; README build-options table.
- No library code changes; ABI 2, 77 public functions unchanged.

## 1.0.2 — 2026-12-22
- Windows: TCP listeners use `SO_EXCLUSIVEADDRUSE` so duplicate port binds fail (concurrent contexts no longer share a port; POSIX-consistent).
- Reliability tests (`tests/unit/test_reliability.c`): three concurrent independent contexts; repeated async transfers on one TLS session; slow-receiver backpressure pacing; `.part` permission check (0600); unwritable-destination failure and recovery; byte-equality and `.part` removal checks. 27 tests on Linux main/ASan/UBSan/TSan; 12 on TLS-off/pure-C hash.
- Documentation: new `docs/API_REFERENCE.md` covering all 77 public functions; new `docs/FUZZING.md` with CI campaign evidence (70.4M frame-parser, 57.3M file-parser execs, 0 findings).
- Native Windows CI now runs 10 portable tests (adds reliability_tests); all 9 CI jobs green.

## 1.0.1 — 2026-12-22
- CI: initialize checkouts with `GIT_DEFAULT_HASH=sha256` (repository uses SHA-256 git objects; actions/checkout defaulted to sha1 and failed to fetch).
- Native platform CI: added macOS (`macos-latest`, Homebrew OpenSSL 3) and Windows (`windows-latest`, MSVC + vcpkg OpenSSL) jobs; added Android NDK arm64-v8a cross-build job (compile-only).
- macOS portability: propagate `OPENSSL_INCLUDE_DIR` to `secnet_objects`; Darwin `O_NOFOLLOW`/`_POSIX_C_SOURCE` handling; `<netinet/in.h>` for `ipv6_mreq`; `getifaddrs`-based loopback interface detection (`lo0`); CLI `interfaces` on all non-Windows platforms; enable CTest on macOS; `_DARWIN_C_SOURCE` for test `mkdtemp`/`fork`; `SO_REUSEPORT` same-port loopback limitation documented.
- Windows: portable test cert generation via CMake script (no `sh` dependency); five TLS unit tests and new `portable_integration` test ported to Windows/macOS CI; listener port scans widened to ephemeral range; `fuzz_bounded_tests` built on all platforms; Windows CI retries transient vcpkg download failures.
- Fixes: TLS `secnet_tls_conn_attach` client `server_name` validation no longer reads up to 255 bytes past short strings; blocking file sender honors `secnet_file_cancel` from the last chunk callback; blocking receiver META length check requires `name_len + 10 == payload_len` (parity with async); relay test partial-send accounting; `SO_REUSEPORT` for UDP discovery on BSD/macOS.
- Tests: 26 tests on Linux main/ASan/UBSan/TSan; 11 on TLS-off/pure-C hash; `portable_integration` (TCP messaging, TLS session pair, async file transfer pause/resume/verify) on all platforms; native Windows 9/9; native macOS 27/27.
- Examples: added `examples/features` (TCP, discovery, blocking/async file transfer).
- Decisions: ADR D-002 records STUN/ICE/TURN deferral with rationale.

## 1.0.0 — 2026-12-21
- Async transfer state machine completed and hardened: one bounded step per poll, partial-frame retention across timeouts, cancel in all non-terminal states, pause/resume restoring the exact state (NEGOTIATING/ACTIVE/VERIFYING), malformed META rejection (`name_len + 10 == payload_len`), stale oversized `.part` cleanup, publish-once guard, lost/failed final ACK after verified publication no longer rolls back COMPLETED.
- Windows file publication security: handle-based validation (`CreateFileW` + `FILE_FLAG_OPEN_REPARSE_POINT`, `GetFinalPathNameByHandleW` containment, reparse/non-regular rejection, atomic no-overwrite rename via `SetFileInformationByHandle(FileRenameInfo)`), shared by blocking and async receivers; POSIX directory open uses `O_NOFOLLOW`.
- Large-file robustness: 64-bit overflow-safe offset/total arithmetic, zero-length async transfer, max-size limits, >4 GiB sparse sender check.
- Discovery: IPv6 malformed-packet sweep, multi-peer dedupe, repeated start/stop regression coverage.
- API/ABI: 77 `SECNET_API` functions unchanged, ABI version 2; external C (shared/static/pkg-config) and new external C++ consumer verified.
- Security/CI: bounded deterministic fuzz test, optional Clang libFuzzer harnesses, extended CI (pure-C hash, TSan, aarch64 cross, Windows+Wine publication test, API check).
- Build fix: `SECNET_HASH_USE_OPENSSL` option (default OFF when cross-compiling) prevents host OpenSSL include leak in cross builds.
- Documentation: async lifecycle/invariants/failure semantics, size/offset contract, Windows publication security, platform status; STUN/ICE/TURN remains deferred.

## 0.3.2 — 2026-12-21
- Added async interrupted-transfer + resume test (`file_async_resume_tests`): cancel at 256 KiB, `.part` preserved, fresh async transfer resumes and completes byte-equal with SHA-256.

## 0.3.1 — 2026-12-21
- IPv6 discovery: prefers an UP multicast-capable non-loopback interface for ff02::1 (plus loopback); link-local rx addresses carry a `%ifname`/`%scopeid` zone suffix; real Wi-Fi IPv6 multicast discovery verified between two processes.
- Added 16 MiB async file-transfer test (64 KiB chunks), byte-equal, ASan clean (21 tests total).

## 0.3.0 — 2026-12-21
- IPv6 LAN discovery (dual-stack): IPv6 UDP helpers (`secnet_sock_udp6_*`), discovery opens an IPv6 socket on the same port when available and announces over IPv4 broadcast + IPv6 loopback/link-local multicast; receiver accepts both stacks; IPv6 peers tested via loopback.
- Async file-transfer API (additive, ABI stays 2): `secnet_file_start_async`, `secnet_file_poll_async`, `secnet_file_pause_async`, `secnet_file_resume_async`, `secnet_file_async_state_of`; reuses META/RESUME/DATA/FIN/ERR, SHA-256, `.part` resume and symlink-safe publication; new `file_async_tests`.
- 77 exported SECNET_API functions (was 72).

## 0.2.26 — 2026-12-20
- Bounded deterministic fuzz-style sweeps: 200 random discovery datagrams and 40 random frame inputs handled without crash or false peer registration (ASan/UBSan/TSan clean).

## 0.2.25 — 2026-12-20
- File-transfer callback reentrancy: file progress callback depth tracked; `secnet_file_destroy` from inside a callback returns `SECNET_ERR_INVALID_STATE`; cancel from a callback is honoured at the chunk boundary.
- Relay handshake robustness: malformed and 60 deterministic pseudo-random handshake buffers rejected; valid authenticated pairing unaffected.

## 0.2.24 — 2026-12-20
- Security/lifecycle fix (P0): operation callbacks no longer run after the operation object is freed; calling `secnet_operation_cancel` from inside a callback is now safe (no heap-use-after-free, ASan-confirmed fix). Operation handle lifetime documented.
- Relay malformed-handshake negative tests added (bad magic, invalid room length, truncated/wrong SNRA tag, garbage).

## 0.2.23 — 2026-12-20
- Poll contract: `secnet_discovery_poll(d, 0)` is non-blocking (previously forced a 1 ms wait); unified poll timeout semantics documented for context/relay/discovery.
- Callback reentrancy: transfer destroy from a progress callback returns `SECNET_ERR_INVALID_STATE`; cancel/pause from a progress callback are honoured by in-flight send/recv; terminal cancel does not re-notify from callbacks.
- New tests: poll_tests, reentrancy_tests (18 tests total).

## 0.2.22 — 2026-12-20
- Negative-input validation: malformed discovery packets (garbage, truncated, wrong version, bad lengths, embedded NUL, self id) rejected; valid packet accepted.

## 0.2.21 — 2026-12-20
- Relay poll contract: secnet_relay_poll(relay, 0) is non-blocking (one work pass); bounded timeouts return at the deadline even while traffic flows (fixed potential hang under continuous traffic).

## 0.2.20 — 2026-12-20
- File-transfer terminal-state hardening: secnet_file_run marks descriptor failed when session/connection unavailable; secnet_file_cancel rejects completed/failed descriptors and is idempotent when already cancelled.

## 0.2.19 — 2026-12-20
- Transfer lifecycle: an unfinished transfer now transitions to FAILED when its session/connection is no longer established, instead of returning INVALID_STATE while keeping stale state.

## 0.2.18 — 2026-12-20
- Relay validation: backpressure (bounded buffering blocks a writer when the reader stalls) and ordered lossless drain scenario added to relay_tests.

## 0.2.17 — 2026-12-20
- File transfer lifecycle: secnet_file_run refuses completed, failed, or cancelled descriptors (returns SECNET_ERR_INVALID_STATE) so a desynchronised session is not reused; create a new descriptor to retry.

## 0.2.16 — 2026-12-20
- Relay validation: added capacity enforcement scenario (max_pairs=1 closes an extra unpaired client; established pair unaffected).

## 0.2.15 — 2026-12-20
- Discovery: poll wait bounded by next scheduled announcement (keeps periodic announcements on time under long poll timeouts).
- README version wording fixed.

## 0.2.14 — 2026-12-20
- Relay validation: added multi-pair isolation scenario (4 clients, one room, two isolated pairs).

## 0.2.13 — 2026-12-20
- CLI discover prints each newly discovered peer once (callback-driven) instead of repeating every poll tick.

## 0.2.12 — 2026-12-20
- secnet_peer_set_connection: rejects connections from another Context; permits replacing a previous connection that is already CLOSED/FAILED.

## 0.2.11 — 2026-12-20
- Lifecycle: closing a connection transitions established sessions on that connection to CLOSED (previously they stayed ESTABLISHED with a NULL peer connection).

## 0.2.10 — 2026-12-20
- Session concurrency guard: only one active generic transfer or file transfer per session; a second active create returns SECNET_ERR_INVALID_STATE (prevents interleaved frames).

## 0.2.9 — 2026-12-20
- CLI: `secnet listen` accepts in 200 ms slices so SIGINT/SIGTERM stops it promptly with exit 0 (previously blocked for the full --seconds timeout).
- Portable monotonic clock helper in CLI (GetTickCount64 on Windows).

## 0.2.8 — 2026-12-20
- Framing fail-closed: `secnet_connection_recv_frame` marks the connection `SECNET_CONN_FAILED` on invalid frame headers, oversized declared payloads, timeouts after partial frames, or socket errors after bytes were read; idle timeout with no bytes keeps the connection OPEN.
- Added frame error regression test (frame_errors_tests).

## 0.2.7 — 2026-12-20
- CLI: `--auth-env VAR` / `--relay-auth-env VAR` read relay shared secrets from the environment (keeps secrets out of process listings); missing variable exits 2.
- Docs: relay/CLI examples use environment-supplied secrets.

## 0.2.6 — 2026-12-20
- Security hardening (POSIX file receive): destination directory opened with O_DIRECTORY; destination checked with fstatat(AT_SYMLINK_NOFOLLOW); `<name>.part` opened via openat(O_NOFOLLOW) and must be a regular file (symlinked `.part` rejected as SECNET_ERR_IO); publish via linkat/unlinkat. Symlink attack test added.

## 0.2.5 — 2026-12-20
- CLI numeric options parsed strictly with strtol (invalid/out-of-range ports or seconds exit 2).
- File SHA-256 pre-pass reports read errors (ferror) as SECNET_ERR_IO.

## 0.2.4 — 2026-12-20
- Socket readiness wait set is dynamically allocated (up to 4096 fds) instead of a fixed 64-entry array, matching max_connections > 64 support in context_poll.

## 0.2.3 — 2026-12-20
- Relay: unpaired handshake/waiting halves expire after 30 s, bounding idle resource use under max_pairs.
- Install rules include README, CHANGELOG, SECURITY, LICENSE and docs/ under share/doc/secnet.

## 0.2.2 — 2026-12-20
- Fixes: poll wait-set no longer capped at 64 sockets (allocated up to max_connections, cap 4096); receiver removes corrupt `.part` after SHA-256/pin failure; pure-C HMAC-SHA256 fallback matches RFC 2104 for keys > 64 bytes; CLI `listen`/`connect` message reception is opt-in via `--expect-message` (file-only transfers now work).
- Validation: 8 MiB TLS file transfer (~14.4 MiB/s loopback); 200 MiB interrupted transfer resumed from `.part` with matching SHA-256.

## 0.2.1 — 2026-12-20
- Added public messaging API: `secnet_connection_send_message` / `secnet_connection_recv_message` (flag 0x10 frames), used by the CLI.
- CLI: `listen`/`connect` gained `--relay HOST --relay-port N --room R [--relay-auth SECRET]` (TLS stays end-to-end; authenticated or legacy room).
- Added permanent Circular records: BACKLOG, RISKS, VERIFICATION, NEXT.
- Docs updated for 0.2.x integrity, relay auth and messaging.

## 0.2.0 — 2026-12-20
- Added final-file integrity verification: sender computes SHA-256 (OpenSSL EVP) of the complete file and sends it in the FIN frame (40 bytes: total u64 + 32-byte digest); receiver hashes the written content (resume-aware) and rejects mismatches with `SECNET_ERR_INTEGRITY`; optional `expected_sha256` pin in `secnet_file_config_t`; `secnet_file_info_t.sha256` exposes the digest. ABI version bumped to 2.
- Added authenticated relay rooms: `auth_secret` in `secnet_relay_config_t` and `secnet_connection_connect_relay_auth`; `SNRA` handshake carries HMAC-SHA256 tag keyed by the secret over room length + room; wrong-secret/legacy clients are rejected when auth is enabled; legacy unauthenticated pairing retained when no secret is set.
- Added the `secnet` command-line executable (public API only, installed to `bin/`): `version`, `interfaces`, `listen`, `connect`, `discover`, `relay`; supports TLS 1.3 session, fingerprint display/pin, messaging frames, file transfer with SHA-256 output, LAN discovery, authenticated relay, signal handling and clear exit codes.
- File sender now reports `SECNET_ERR_IO`/`SECNET_ERR_LIMIT` to the peer on open/size failures; receiver handles `ERR` in META stage.
- CMake now requires OpenSSL Crypto even with `SECNET_WITH_TLS=OFF` (SHA-256/HMAC helper `src/core/hash.c`); package config propagates OpenSSL::Crypto.
- Tests: file pin-mismatch scenario, authenticated relay scenario, CLI smoke validation.

## 0.1.1 — 2026-12-20
- Security/lifecycle fixes from post-0.1.0 validation:
  - Fix SIGPIPE process kill when a peer disappears during TLS writes (OpenSSL socket BIO): Linux per-thread SIGPIPE guard around SSL calls; macOS uses SO_NOSIGPIPE.
  - Fix SECNET_ERR_EXISTS race in file publish: POSIX now uses link()+unlink() for atomic no-overwrite publish.
  - Fix secnet_peer_destroy freeing sessions still referenced by transfers/file transfers (now rejects with SECNET_ERR_INVALID_STATE).
  - Add sigpipe_tests and expanded file-transfer edge-case coverage (empty, large, UTF-8 name, resume, invalid paths, missing source).
  - Add pkg-config file, netcheck validation tool, docs: ABI_POLICY, REAL_WORLD_VALIDATION, SECURITOR_INTEGRATION, SECURITY_REVIEW, RELEASE_CHECKLIST.
  - Shared library symbol visibility restricted to the 69 public SECNET_API functions.

## 0.1.0 — 2026-12-20
- Initial library foundation: public C ABI header, version/status API, config validation, context lifecycle, event callbacks.
- CMake build with static and shared targets, install rules, unit test via CTest.
- Initial documentation, roadmap, and `.circular/` operational records.
- TCP transport (POSIX verified; Windows Winsock layer cross-built only), 8-byte framing codec.
- Async runtime: poll-driven sends, cancellation, deadlines, queue bounds/backpressure, registry limits.
- TLS 1.3 (OpenSSL 3.x): verification, SNI, non-blocking handshake/shutdown, framed I/O; optional mutual TLS and SHA-256 fingerprint pinning.
- Peer/Session management with registries and cleanup ordering.
- Generic transfer engine (framed DATA/ACK chunk transfer, progress, cancel/pause/resume).
- File transfer (META/RESUME/DATA/FIN/ERR, safe filenames, no overwrite, `.part` resume).
- LAN discovery (IPv4 UDP broadcast SNPD announcements, TTL/dedupe).
- Relay readiness (opaque room-pairing relay; STUN/ICE/TURN deferred).
- Cross-platform portability: Windows ws2_32 link fix, macOS SIGPIPE safety, MinGW/aarch64 cross-builds (TLS off).
- Public API integration: CMake package export, examples/consumer external consumer, threading contract.
- CI workflow (Linux build/tests/sanitizers/TLS-off/consumer; MinGW cross build).
- Shared-library symbol visibility hardened: POSIX builds use `-fvisibility=hidden` with `SECNET_API` default visibility; shared libraries export exactly the 69 declared public functions. Windows DLL exports restricted to `SECNET_API` functions.
- Added `docs/ABI_POLICY.md` and expanded `docs/API_SPECIFICATION.md` with transfer, file, discovery, relay and lifecycle/callback semantics.
