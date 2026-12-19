# State
- Version: 0.1.0 (unreleased)
- Stage: M0 complete; M1 runtime + async + framing VERIFIED; M2 POSIX TCP VERIFIED; M3 framing VERIFIED.
- Implemented: core API, POSIX TCP, Windows socket stub, framing codec, async send/poll/cancel, framed send/recv, connection registry/limits, backpressure, timeout, safe shutdown.
- Verified: Linux GCC build -Werror clean; CTest 3/3 PASS; ASan/UBSan 3/3 PASS.
- NOT_TESTED: Windows, macOS, Android, iOS; TLS; multi-threaded access; concurrent stress.
- Next: T-007 TLS 1.3 transport integration with certificate verification (OpenSSL 3.5.5 available locally).
