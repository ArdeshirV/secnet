# Plan

## Completed
- [COMPLETED] T-001 Inspect repository and Git state (empty repo, LGPL-2.1, initial commit).
- [COMPLETED] T-002 Establish `.circular/` records and docs foundation.
- [COMPLETED] T-003 CMake foundation with static/shared library, install rules, warnings-as-errors.
- [COMPLETED] T-004 Public C ABI header and core runtime (version, config, context lifecycle, events).
- [COMPLETED] T-005 Unit tests + sanitizer verification + install check.

## Ready / Next
- [READY] T-006 TCP transport: implement POSIX/Winsock abstraction, connect/listen/accept/send/recv with partial read/write and timeouts (M2). Acceptance: two-process localhost exchange test passes, timeout and disconnect tests pass.

## Pending
- [NOT_STARTED] T-007 TLS 1.3 transport integration with certificate verification (OpenSSL or system TLS), negative cert tests (M3).
- [NOT_STARTED] T-008 Thread-safe async event loop, cancellation, timeout scheduler in core (M1 remainder).
- [NOT_STARTED] T-009 Peer/connection state machine and reconnection (M4).
- [NOT_STARTED] T-010 Peer identity/authentication boundary (M4).
- [NOT_STARTED] T-011 Session lifecycle and replay-protection requirements (M4).
- [NOT_STARTED] T-012 Generic framed binary transfer with limits and cancellation (M5).
- [NOT_STARTED] T-013 Streaming chunked resumable file transfer with integrity and path-traversal protection (M6).
- [NOT_STARTED] T-014 LAN UDP discovery subsystem (M7).
- [NOT_STARTED] T-015 NAT traversal/relay evaluation and optional relay (M8).
- [NOT_STARTED] T-016 Cross-platform CI/builds for Windows/macOS/mobile (M9).
- [NOT_STARTED] T-017 Hardening: concurrency, stress, static analysis, dependency/security review (M10).
- [NOT_STARTED] T-018 Release preparation (M11).
- [NOT_STARTED] T-019 Public API documentation generation (Doxygen) and examples directory.
