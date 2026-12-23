# Roadmap

- **M0 Foundation — COMPLETE (Linux VERIFIED):** CMake, warnings-as-errors, static/shared targets, unit test, docs, `.circular/` records.
- **M1 Core runtime and public API — COMPLETE (VERIFIED):** context lifecycle, events, async poll/send/cancel, deadlines, backpressure, registry limits.
- **M2 TCP transport — COMPLETE (VERIFIED Linux/macOS/Windows native CI + MinGW/Wine):** non-blocking IPv4/IPv6 connect/listen/accept, partial I/O, timeouts.
- **M3 Framing — COMPLETE (VERIFIED):** 8-byte header codec, 64 MiB hard limit.
- **M3b TLS 1.3 — COMPLETE (Linux loopback VERIFIED):** OpenSSL 3.x, verification, SNI, non-blocking handshake/shutdown, framed I/O; optional mTLS and fingerprint pinning.
- **M4 Peers and sessions — COMPLETE (VERIFIED):** lifecycle, registry, establish/close transitions, certificate fingerprint binding.
- **M5 Generic data transfer — COMPLETE (VERIFIED):** framed DATA/ACK chunking, progress, cancel/pause/resume, duplicate re-ACK.
- **M6 File transfer — COMPLETE (VERIFIED):** META/RESUME/DATA/FIN/ERR, safe names, no overwrite, `.part` resume.
- **M7 LAN discovery — COMPLETE (VERIFIED):** IPv4 UDP broadcast SNPD + IPv6 `ff02::1` multicast, interface selection, link-local `%zone`, TTL/dedupe.
- **M8 Relay readiness — COMPLETE:** opaque room-pairing relay with optional HMAC-SHA256 SNRA auth; STUN Binding client (RFC 5389) implemented; ICE/TURN deferred (D-002).
- **M9 Cross-platform build/verification — COMPLETE for available environments:** native macOS and Windows CI, MinGW/Wine, aarch64 Linux + Android arm64 cross-builds, macOS x86_64/arm64 cross via `MacOSX.sdk`; Android runtime and iOS BLOCKED; physical two-device LAN NOT PERFORMED.
- **M10 Reliability/security hardening — COMPLETE for available environments:** lifecycle/reference-safety fixes, ASan/UBSan/TSan clean, fuzzing targets, security review package; independent audit and real LAN/WAN BLOCKED/DEFERRED.
- **M11 Release preparation — COMPLETE:** 1.1.8 tagged (annotated), source release published; two-device/platform gaps documented.

Current release: 1.1.8 (ABI 2, 78 public functions). Production validation remains incomplete (physical two-device LAN, Android/iOS runtime, independent audit).
