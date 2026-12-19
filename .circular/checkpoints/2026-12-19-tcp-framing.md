# State
- Version: 0.1.0 (unreleased)
- Stage: M0 complete; M2 POSIX TCP basic + M3 framing partial complete; M1 partial.
- Implemented: core API, POSIX non-blocking TCP (IPv4/IPv6, timeouts, partial I/O), Windows Winsock variant (unverified), framing header codec, public connection/listener API.
- Verified: Linux GCC build -Werror clean; CTest 2/2 PASS; ASan/UBSan 2/2 PASS.
- NOT_TESTED: Windows, macOS, Android, iOS; TLS; async event loop; multi-threaded access.
- Next: T-008 TLS 1.3 transport with OpenSSL (verify certs, reject invalid), or async/event model.
