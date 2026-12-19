# State
- Version: 0.1.0 (unreleased)
- Stage: Stage 1 Core Stabilization COMPLETE; M1/M2/M3/T-007 VERIFIED.
- Implemented: core API, POSIX + Windows socket layers, framing codec, async poll/send/cancel/backpressure/deadlines/registry limits, TLS 1.3 via OpenSSL 3.x, proper resource cleanup on destroy.
- Verified: Linux GCC -Werror; CTest 5/5 PASS; ASan/UBSan 5/5 PASS; TLS-off build 3/3 PASS.
- NOT_TESTED: Windows, macOS, Android, iOS; multi-threaded access/TSan; cross-platform TLS; real network TLS (loopback only).
- Next: Stage 2 — T-009 Peer Identity and Session Management.
