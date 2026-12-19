# Changelog

## 0.1.0 — Unreleased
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
