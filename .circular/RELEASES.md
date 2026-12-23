# Releases

All releases published as source only (no platform binaries). Every tag annotated and pushed to `origin`.

| Version | Tag | Highlights |
|---|---|---|
| 0.1.0 | v0.1.0 | First release: TCP, framing, async runtime, TLS 1.3, peer/session, transfer, file transfer, discovery, relay, CLI-less library |
| 0.1.1 | v0.1.1 | SIGPIPE fix in TLS writes; atomic link()-based file publish; peer-destroy guard |
| 0.2.0 | v0.2.0 | File SHA-256 integrity + pin; authenticated relay rooms (HMAC); secnet CLI; pure-C hash fallback; ABI 2 |
| 0.2.1 | v0.2.1 | Messaging API (flag 0x10); CLI relay path; Circular inventory records |
| 0.2.2 | v0.2.2 | Poll wait-set cap fix; corrupt .part cleanup; RFC2104 long-key HMAC; CLI --expect-message; resume/throughput validation |
| 0.2.3 | v0.2.3 | Relay unpaired-half 30s expiry; install docs into share/doc |
| 0.2.4 | v0.2.4 | Dynamic pollfd/WSAPOLLFD wait set (up to 4096) |
| 0.2.5 | v0.2.5 | Strict CLI numeric validation; file read-error check |
| 0.2.6 | v0.2.6 | POSIX file receive symlink/TOCTOU hardening (openat O_NOFOLLOW, fstatat, linkat) |
| 0.2.7 | v0.2.7 | CLI --auth-env/--relay-auth-env secret hygiene |
| 0.2.8 | v0.2.8 | Frame desync fail-closed (SECNET_CONN_FAILED); frame_errors_tests |
| 0.2.9 | v0.2.9 | CLI listen SIGINT/SIGTERM responsiveness; portable clock |
| 0.2.10 | v0.2.10 | One active transfer per session guard |
| 0.2.11 | v0.2.11 | Connection close transitions sessions to CLOSED |
| 0.2.12 | v0.2.12 | peer_set_connection context check + dead-connection replacement |
| 0.2.13 | v0.2.13 | CLI discover prints each peer once |
| 0.2.14 | v0.2.14 | Relay multi-pair isolation validation |
| 0.2.15 | v0.2.15 | Discovery poll wait bounded by announce schedule |
| 0.2.16 | v0.2.16 | Relay capacity (max_pairs) enforcement validation |
| 0.2.18 | v0.2.18 | Relay backpressure + ordered drain validation |
| 0.2.19 | v0.2.19 | Unfinished transfer -> FAILED on lost connection/session |
| 0.2.20 | v0.2.20 | File-transfer terminal state hardening (failure marking, cancel semantics) |
| 0.2.21 | v0.2.21 | Relay poll honors zero/bounded timeout under traffic |
| 0.2.22 | v0.2.22 | Malformed discovery packet validation |
| 0.2.23 | v0.2.23 | Discovery poll zero-timeout non-blocking; transfer callback reentrancy (destroy reject, cancel/pause honoured) |
| 0.2.24 | v0.2.24 | P0: operation callback UAF fix (cancel from callback safe); relay malformed-handshake tests |
| 0.2.25 | v0.2.25 | File callback reentrancy guard; relay handshake fuzz-style tests |
| 0.2.26 | v0.2.26 | Deterministic fuzz-style discovery/frame parser sweeps |
| 0.3.0 | v0.3.0 | Dual-stack IPv6 discovery; async file-transfer API (poll/pause/resume) |
| 0.3.1 | v0.3.1 | IPv6 interface selection + link-local scope suffix; 16 MiB async transfer test |
| 0.3.2 | v0.3.2 | Async interrupted-transfer resume test |

## v1.0.0 — 2026-12-21
- Commit: 4636918 (Stage 7); annotated tag v1.0.0 pushed (tag object 494c1eb).
- GitHub release: https://github.com/ArdeshirV/secnet/releases/tag/v1.0.0 (published, not draft/prerelease).
- ABI: 2 (unchanged); 77 SECNET_API functions.
- Verification: Linux x86_64 main/ASan/UBSan/TSan 25/25; TLS-off 10/10; TLS-off pure-C hash 10/10; fresh clone 25/25; install + external C/C++ consumers PASS; MinGW TLS-off cross-build + Wine publication test PASS; aarch64 TLS-off cross-build BUILT.
- Classification: v1.0.0 RELEASED — PRODUCTION VALIDATION INCOMPLETE (native non-Linux runtime, two-device LAN, independent audit, STUN/ICE/TURN deferred/blocked).

## v1.0.1 — 2026-12-22
- Commit: 1138ee0 (tag v1.0.1, tag object 0e876e0); records follow at abebe58. ABI 2, 77 public functions.
- GitHub release: https://github.com/ArdeshirV/secnet/releases/tag/v1.0.1 (published).
- Contents: CI object-format fix and native macOS/Windows/Android jobs, macOS portability, portable Windows test suite (portable_integration + 5 TLS tests, CMake cert generation), TLS server_name OOB fix, blocking sender cancel fix, META length parity, features example, ADR D-002.
- Verification: Linux main/ASan/TSan 26/26, TLS-off/pure-C 11/11; CI 9 jobs green at f821193 (linux, macos 26/26, windows-native 9/9, mingw-cross, windows-wine, aarch64-cross, fuzz, android-ndk); install + C/C++ consumers + features example PASS.
- Classification: v1.0.1 RELEASED — PRODUCTION VALIDATION INCOMPLETE.

## v1.0.2 — 2026-12-22
- Patch release: Windows SO_EXCLUSIVEADDRUSE listener fix; reliability test suite; API reference and fuzzing documentation.
- ABI 2, 77 public functions; 27 tests main/ASan/TSan, 12 TLS-off/pure-C.

## v1.0.3 — 2026-12-22
- Patch release: no library code changes; IPv6 portable test, larger reliability transfers, performance baseline, Android example CI, docs.
- ABI 2, 77 functions; 27 tests main/ASan/TSan, 12 TLS-off/pure-C.

## v1.1.0 — 2026-12-22
- Minor release: additive `secnet_stun_binding` (RFC 5389 Binding client), 78 SECNET_API functions, ABI 2 unchanged; constant-time relay HMAC tag and TLS pin comparison; macOS x86_64/arm64 cross toolchain; expanded Windows/macOS test portability.
- Local: main/ASan/UBSan/TSan 28/28, TLS-off/pure-C 13/13, external C consumer PASS, 78 declared == exported.
- CI: linux, macos, windows-native, mingw-cross, aarch64-cross, android-ndk, fuzz, windows-wine; API symbol count check updated to 78 (65bd73d).

## v1.1.1 — 2026-12-22
- Patch: netcheck --sni fix, STUN response validation order hardening, ABI snapshot guard, portable async failure test, cross-network validation docs, ICE/TURN roadmap, security review package.
- ABI 2; 78 functions; 30 tests main/ASan/TSan, 14 TLS-off/pure-C.
- Tag v1.1.1 -> 7d23dc2; CI all 8 jobs green on 7d23dc2; GitHub release https://github.com/ArdeshirV/secnet/releases/tag/v1.1.1 published.

## v1.1.2 — 2026-12-22
- Tag v1.1.2 -> 0ba7db7; GitHub release https://github.com/ArdeshirV/secnet/releases/tag/v1.1.2
- Portable STUN tests on Windows/macOS CI, poll timing relaxation, hardened cross-container validation script (IPv4/IPv6 TLS async, SHA-256 match, IPv4+IPv6 discovery). ABI 2, 78 functions, 30 tests main/ASan/TSan, 14 TLS-off/pure-C.

## v1.1.3 — 2026-12-22
- Transfer receiver bounds validation fix, portable transfer bounds test, STUN parser extraction + fuzz harness, 31 tests main/ASan/TSan, 14 TLS-off/pure-C. ABI 2, 78 functions.
- Tag v1.1.3 -> 8c29cbe; GitHub release https://github.com/ArdeshirV/secnet/releases/tag/v1.1.3. All CI jobs green on code commit 4bbebe2; macOS runner cancelled on version-bump commit (infrastructure queue).

## v1.1.4 — 2026-12-22
- Tag v1.1.4 -> 1ac3b9f; GitHub release https://github.com/ArdeshirV/secnet/releases/tag/v1.1.4
- STUN response source address/port validation (RFC 5389 7.3.1), spoofed-source regression test. ABI 2, 78 functions, 31 tests main/ASan/TSan, 14 TLS-off/pure-C. CI all green on code commit 0ec23b7; macOS runner cancelled in queue on version-bump commit.

## v1.1.5 — 2026-12-22
- Tag v1.1.5 -> e92d37b; GitHub release https://github.com/ArdeshirV/secnet/releases/tag/v1.1.5
- Fix secnet_session_close overwriting pending connection operation; regression test; CI netcheck smoke retry. ABI 2, 78 functions, 31 tests main/ASan/TSan, 14 TLS-off/pure-C. CI 8 jobs green on e92d37b.

## v1.1.6 — 2026-12-22
- Tag v1.1.6 -> 6e85cc1; GitHub release https://github.com/ArdeshirV/secnet/releases/tag/v1.1.6
- Pure-C HMAC key material and relay auth key zeroization. ABI 2, 78 functions, 31 tests main/ASan/TSan, 14 TLS-off/pure-C. CI 8 jobs green on 6e85cc1.

## v1.1.7 — 2026-12-23
- Tag v1.1.7 -> 0ca28b9; GitHub release https://github.com/ArdeshirV/secnet/releases/tag/v1.1.7
- netcheck client SERVER fingerprint output; documentation accuracy; two-device procedure. No library code changes; ABI 2, 78 functions. CI green except macOS runner cancelled in queue (passed on dc4bd1b).

## v1.1.8 — 2026-12-23
- Tag v1.1.8 -> 0b5105c; GitHub release https://github.com/ArdeshirV/secnet/releases/tag/v1.1.8
- STUN server IP-literal validation; fuzz corpus generator; auditor questions; docs sync. ABI 2, 78 functions, 31 tests main/ASan/TSan, 14 TLS-off/pure-C. CI 8 jobs green on code commit 82d7ee2; macOS runner cancelled in queue on version-bump commit.

## v1.1.9 — 2026-12-23
- Tag v1.1.9 -> 779c52c; GitHub release https://github.com/ArdeshirV/secnet/releases/tag/v1.1.9
- Android SELinux linkat EACCES -> renameat2(RENAME_NOREPLACE) publication fallback; Android 13 emulator TLS 1.3 + async file self-check PASS. ABI 2, 78 functions.
