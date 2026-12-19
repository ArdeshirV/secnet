# State
- Version: 0.1.0 (unreleased)
- Stage: M0 COMPLETE; M1 runtime VERIFIED; M2 POSIX TCP VERIFIED; M3 framing VERIFIED; M4 TLS 1.3 PARTIAL (core client/server verified on Linux, mutual TLS not implemented).
- Implemented: core API, POSIX + Windows socket layers, framing codec, async poll/send/cancel/backpressure/deadlines/registry limits, TLS 1.3 via OpenSSL 3.x (handshake, verification, SNI, non-blocking poll-driven, graceful shutdown, sync/async/framed I/O).
- Verified: Linux GCC -Werror; CTest 4/4 PASS; ASan/UBSan 4/4 PASS; TLS-off build 3/3 PASS.
- NOT_TESTED: Windows, macOS, Android, iOS; multi-threaded access/TSan; cross-platform TLS; real network TLS (loopback only).
- Next: T-009 peer/session management; optional TLS mutual auth; benchmarks/resource measurements.
