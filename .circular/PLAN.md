# Plan

## Completed
- [COMPLETED] T-001 Inspect repository and Git state (empty repo, LGPL-2.1, initial commit).
- [COMPLETED] T-002 Establish `.circular/` records and docs foundation.
- [COMPLETED] T-003 CMake foundation with static/shared library, install rules, warnings-as-errors.
- [COMPLETED] T-004 Public C ABI header and core runtime (version, config, context lifecycle, events).
- [COMPLETED] T-005 Unit tests + sanitizer verification + install check.

## Ready / Next
- [COMPLETED] T-006 TCP transport (POSIX verified; Windows filename implemented but NOT_TESTED): non-blocking IPv4/IPv6 sockets, partial read/write, timeouts, localhost fork integration tests PASS.
- [COMPLETED] T-006b TCP hardening: connection registry/limits, backpressure, cancellation, shutdown during active ops, timeout handling VERIFIED.

## Pending
- [COMPLETED] T-007 TLS 1.3 transport (OpenSSL 3.5.5): TLS1.3-only, chain/hostname/IP verification, SNI, non-blocking poll-driven handshake/shutdown/I/O, cancel/timeout, reentrant close fix, positive+negative tests PASS.
- [COMPLETED] T-007b TLS hardening (Stage 7): optional mTLS (client certs + server require_client_cert), SHA-256 fingerprint extraction + pinning, tests PASS.
- [COMPLETED] T-008 Async runtime: poll-based event loop, per-operation deadline, cancellation, backpressure, safe shutdown VERIFIED. Thread-safety remains NOT_STARTED.
- [COMPLETED] T-009 Peer Identity and Session Management (Stage 2): Peer/Session API, registry, lifecycle, connection association, cleanup fixes VERIFIED.
- [READY] T-010 Peer identity/authentication boundary (Stage 2 follow-up).
- [READY] T-010 Peer identity/authentication boundary (Stage 2 follow-up).
- [READY] T-011 Session lifecycle and replay-protection requirements (Stage 2 follow-up).
- [COMPLETED] T-003b Framing: 8-byte header codec, stream reconstruction (partial header/payload, multiple frames), malformed/oversize/bad-version rejection VERIFIED.
- [COMPLETED] T-012 Generic Transfer Engine (Stage 3): framed DATA/ACK protocol, chunking, progress, cancel/pause/resume, forked TLS end-to-end test VERIFIED.
- [COMPLETED] T-013 File transfer (Stage 4): framed META/RESUME/DATA/FIN/ERR, safe names, no overwrite, .part resume, bounded chunks, forked TLS test VERIFIED.
- [COMPLETED] T-014 LAN UDP discovery (Stage 5): IPv4 broadcast SNPD announcements, peer registry with TTL, callback, loopback test VERIFIED.
- [COMPLETED] T-015 Relay readiness (Stage 6): opaque room-pairing relay, end-to-end TLS preserved, STUN/ICE/TURN deferred per DECISIONS.md D-001, loopback test VERIFIED.
- [COMPLETED] T-016 Cross-platform portability (Stage 8): ws2_32 link fix, macOS SIGPIPE portability, MinGW + aarch64 cross-builds, docs/PLATFORM_SUPPORT.md VERIFIED/BUILT matrix.
- [NOT_STARTED] T-017 Hardening: concurrency, stress, static analysis, dependency/security review (M10).
- [COMPLETED] T-018 Stage 10 build/CI/packaging/docs: CI workflow, Persian README, changelog, final verification; 0.1.0 remains UNRELEASED.
- [COMPLETED] T-019 Public API + examples + external consumer (Stage 9): CMake package export, examples/consumer verified against installed lib, docs/THREADING.md, README updated.
