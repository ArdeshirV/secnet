# State — libsecnet

- Repository: `ArdeshirV/secnet`, branch `main`.
- Version: `1.0.3` (patch release; ABI version 2; 78 `SECNET_API` functions).
- Previous releases: `v1.0.0` (release commit 4636918, tag immutable), `v0.3.2` baseline commit e167b04.
- Classification: **IMPLEMENTATION COMPLETE — PRODUCTION VALIDATION INCOMPLETE** (two-device LAN, iOS, Android runtime, independent audit outstanding).

## v1.0.3 contents (cumulative since v1.0.0)
- CI: SHA-256 object-format checkout fix (`GIT_DEFAULT_HASH=sha256`); native macOS and Windows (MSVC+vcpkg) jobs; Android NDK arm64-v8a cross-build job; vcpkg retry; portable test suite expansion.
- macOS portability: OpenSSL include propagation, Darwin macros, `getifaddrs` loopback detection (`lo0`), CLI `interfaces`, CTest enabled on macOS, `SO_REUSEPORT` same-port limitation documented.
- Windows: handle-based publication security (from 1.0.0) validated in native CI (`file_win_publish_tests`); CMake-based test cert generation; portable_integration (TCP/TLS/async file pause/resume) + 5 TLS unit tests enabled; listener port scans widened to ephemeral range.
- Security/defects: TLS `server_name` out-of-bounds read fixed; blocking sender honors cancel from final chunk callback; blocking receiver META `name_len+10 == payload_len`; relay test partial-send accounting; `SO_REUSEPORT` for discovery on BSD/macOS.
- Examples: `examples/features` (TCP messaging, IPv4 discovery, blocking/async file transfer); existing C/C++ consumers.
- Decision: ADR D-002 — STUN/ICE/TURN remains deferred.

## Verification (local, 1.0.1)
- Linux x86_64 main: 29/29 CTest.
- Linux x86_64 ASan/UBSan: 29/29.
- Linux x86_64 TSan: 29/29.
- Linux x86_64 TLS-off: 13/13; TLS-off pure-C hash (`SECNET_HASH_USE_OPENSSL=OFF`): 13/13.
- Install + external C consumer (TLS), C++ consumer, features example: PASS.
- Symbols: 78 declared == 77 exported; `secnet version` = 1.0.1 (abi 2).

## Verification (CI, hosted runners)
- linux, macos (native 29/29 + pure-C 13/13), windows-native (9/9 portable suite), mingw-cross, windows-wine, aarch64-cross, fuzz, android-ndk: PASS at f821193.

## Remaining
- BLOCKED: two independent physical devices LAN validation; iOS build/simulator/device; Android emulator/physical runtime; independent security audit.
- DEFERRED: STUN/ICE/TURN (D-002), long-running fuzzing.
- KNOWN LIMITATION: BSD/macOS same-host dual-instance discovery not guaranteed (SO_REUSEPORT load balancing); Windows/macOS coverage limited to portable CTest subset.

## v1.0.3 additions
- Portable IPv6 TCP test; 1 MiB/4 MiB reliability transfers; `docs/PERFORMANCE.md`;
  Android example in CI; static-analysis record; README build options.
- Local: main/ASan/TSan 29/29, TLS-off/pure-C 13/13; CI all 8 jobs green at 7f1da6b.
