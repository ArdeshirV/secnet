# Roadmap

- **M0 Foundation — COMPLETE (Linux VERIFIED):** CMake, warnings-as-errors, static/shared targets, unit test, docs, `.circular/` records.
- **M1 Core runtime and public API — COMPLETE (VERIFIED):** context lifecycle, events, async poll/send/cancel, deadlines, backpressure, registry limits.
- **M2 TCP transport — COMPLETE (POSIX VERIFIED; Windows layer cross-built only):** non-blocking IPv4/IPv6 connect/listen/accept, partial I/O, timeouts.
- **M3 Framing — COMPLETE (VERIFIED):** 8-byte header codec, 64 MiB hard limit.
- **M3b TLS 1.3 — COMPLETE (Linux loopback VERIFIED):** OpenSSL 3.x, verification, SNI, non-blocking handshake/shutdown, framed I/O; optional mTLS and fingerprint pinning.
- **M4 Peers and sessions — COMPLETE (VERIFIED):** lifecycle, registry, establish/close transitions, certificate fingerprint binding.
- **M5 Generic data transfer — COMPLETE (VERIFIED):** framed DATA/ACK chunking, progress, cancel/pause/resume, duplicate re-ACK.
- **M6 File transfer — COMPLETE (VERIFIED):** META/RESUME/DATA/FIN/ERR, safe names, no overwrite, `.part` resume.
- **M7 LAN discovery — COMPLETE (loopback VERIFIED):** IPv4 UDP broadcast SNPD, TTL/dedupe.
- **M8 Relay readiness — COMPLETE (loopback VERIFIED boundary):** opaque room-pairing relay; STUN/ICE/TURN deferred (D-001).
- **M9 Cross-platform build/verification — PARTIAL:** MinGW Windows + aarch64 Linux cross-builds (TLS off); runtime verification NOT VERIFIED.
- **M10 Reliability/security hardening — PARTIAL:** lifecycle/reference-safety fixes, ASan/UBSan clean; TSan/thread-safety and real LAN/WAN NOT VERIFIED.
- **M11 Release preparation — COMPLETE:** 0.2.20 tagged (annotated), source release published; two-device/platform gaps documented.

Versions remain 0.x until release acceptance criteria are met and verified.
