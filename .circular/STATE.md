# State — libsecnet

- Repository: `ArdeshirV/secnet`, branch `main`
- Version: `1.1.7` (released 2026-12-23; ABI 2; 78 `SECNET_API` functions)
- Release tags (immutable): v1.1.7 -> 0ca28b9, v1.1.6 -> 6e85cc1, v1.1.5 -> e92d37b,
  v1.1.4 -> 1ac3b9f, v1.1.3 -> 8c29cbe, v1.1.2 -> 0ba7db7, v1.1.1 -> 7d23dc2,
  v1.1.0 -> 02a5012, v1.0.3 -> f98b2ba, v1.0.0 -> 4636918; baseline e167b04 (v0.3.2)
- Classification: **IMPLEMENTATION COMPLETE — VALIDATION INCOMPLETE**
  (physical two-device LAN, iOS, Android device runtime, independent audit outstanding)

## Implemented / verified (cumulative)
- Core: TCP IPv4/IPv6, non-blocking ops, TLS 1.3 (OpenSSL 3) with mTLS + SHA-256 pin
  (constant-time), framing, generic transfer, blocking + async file transfer
  (SHA-256 verify, atomic publication, `.part` resume, META/FIN failure handling),
  LAN discovery IPv4+IPv6 (ff02::1, link-local zone), opaque relay with SNRA HMAC auth
  (constant-time tag), STUN Binding client (RFC 5389, source/transaction validation),
  CLI, netcheck.
- Fixes: STUN source-address validation (1.1.4); session_close op-queue overwrite (1.1.5);
  transfer receiver zero-length/over-total chunk validation (1.1.3); HMAC/relay key
  zeroization (1.1.6); TLS server_name OOB read; blocking sender cancel; META length
  parity; constant-time relay/pin compares; Windows handle-based publication
  (reparse/containment, no-overwrite rename); POSIX `O_NOFOLLOW`; macOS portability;
  CI SHA-256 object-format checkout fix.
- Tests: 31 main/ASan+UBSan/TSan; 14 TLS-off/pure-C; portable Windows/macOS subset (12
  on Windows MSVC); `api_snapshot` (78 symbols); libFuzzer frame/file/STUN + 20k STUN
  parser sweep; Docker netns validation (IPv4/IPv6 TLS async, pause/resume, discovery).
- Docs: README EN/FA, API_REFERENCE (78 functions), API_SPECIFICATION, PROTOCOL,
  ABI_POLICY, ARCHITECTURE, PLATFORM_SUPPORT, THREADING, SECURITY_REVIEW,
  SECURITY_REVIEW_PACKAGE, FUZZING, PERFORMANCE, REAL_WORLD_VALIDATION,
  CROSS_NETWORK_VALIDATION, STUN_ICE_TURN, ICE_TURN_ROADMAP, CLI_REFERENCE, TROUBLESHOOTING.

## Remaining
- BLOCKED: physical two-device LAN (procedure + netcheck ready, no hardware);
  iOS (no iPhoneOS/iPhoneSimulator SDK locally); Android physical-device/arm64 runtime
  (x86_64 Android 13 emulator TCP/messaging self-check PASSED, TLS off); independent security audit.
- DEFERRED: full ICE/TURN (STUN Binding only, D-002/Option 1); long-running fuzzing.
- KNOWN LIMITATION: BSD/macOS same-host dual-instance discovery not guaranteed
  (SO_REUSEPORT load balancing); Windows/macOS CI runs portable subset.
