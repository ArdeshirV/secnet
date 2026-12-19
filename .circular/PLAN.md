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
- [NOT_STARTED] T-007b TLS follow-ups: mutual TLS (client certs), benchmarks/handshake latency/memory measurements, TSan/threading contract.
- [COMPLETED] T-008 Async runtime: poll-based event loop, per-operation deadline, cancellation, backpressure, safe shutdown VERIFIED. Thread-safety remains NOT_STARTED.
- [NOT_STARTED] T-009 Peer/connection state machine and reconnection (M4).
- [NOT_STARTED] T-010 Peer identity/authentication boundary (M4).
- [NOT_STARTED] T-011 Session lifecycle and replay-protection requirements (M4).
- [COMPLETED] T-003b Framing: 8-byte header codec, stream reconstruction (partial header/payload, multiple frames), malformed/oversize/bad-version rejection VERIFIED.
- [NOT_STARTED] T-012 Generic framed binary transfer with limits and cancellation (M5).
- [NOT_STARTED] T-013 Streaming chunked resumable file transfer with integrity and path-traversal protection (M6).
- [NOT_STARTED] T-014 LAN UDP discovery subsystem (M7).
- [NOT_STARTED] T-015 NAT traversal/relay evaluation and optional relay (M8).
- [NOT_STARTED] T-016 Cross-platform CI/builds for Windows/macOS/mobile (M9).
- [NOT_STARTED] T-017 Hardening: concurrency, stress, static analysis, dependency/security review (M10).
- [NOT_STARTED] T-018 Release preparation (M11).
- [NOT_STARTED] T-019 Public API documentation generation (Doxygen) and examples directory.
