# State
- Version: 0.1.0 (unreleased)
- Stage: Stages 1-8 COMPLETE (Core stabilization, Peer/Session, Generic Transfer, File Transfer, LAN Discovery, Relay Readiness, TLS Hardening + optional mTLS, Cross-Platform Portability); M1/M2/M3/T-007 VERIFIED.
- Implemented: core API, POSIX + Windows socket layers, framing codec, async poll/send/cancel/backpressure/deadlines/registry limits, TLS 1.3 via OpenSSL 3.x, Peer/Session lifecycle with registry, proper resource cleanup, generic framed transfer engine (DATA/ACK, chunking, progress, cancel/pause/resume).
- Verified: Linux GCC -Werror; CTest 11/11 PASS; ASan/UBSan 11/11 PASS; TLS-off build 6/6 PASS.
- Platform: Linux x86_64 FUNCTIONALLY VERIFIED; Linux aarch64 and Windows x86_64 MinGW BUILT (TLS off, cross, not runtime-tested); macOS/Android/iOS NOT VERIFIED. See docs/PLATFORM_SUPPORT.md.
- NOT_TESTED: multi-threaded access/TSan; cross-platform TLS; real network TLS (loopback only); transfer loss/resume recovery.
- Next: Stage 9 — Public API and Integration Readiness.
