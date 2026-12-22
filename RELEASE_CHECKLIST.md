# Release Checklist — libsecnet 1.0.1

Version: `1.0.1` (patch release). ABI version: `2` (unchanged from 1.0.0).

## Gate status (2026-12-21)
- [x] Public API declarations match implementations and exports: 77/77 `SECNET_API` functions; `nm -D` shows no missing/extra symbols.
- [x] Header compiles as C11 and C++17 with warnings-as-errors; external C and C++ consumers pass.
- [x] Version string consistent: `SECNET_VERSION_STRING`, CMake `project(VERSION)`, package version file, pkg-config, docs, `secnet version`.
- [x] Static + shared builds; TLS-on, TLS-off, and TLS-off pure-C hash builds.
- [x] Linux x86_64: CTest 26/26 (main, ASan/UBSan, TSan); TLS-off 11/11; pure-C hash 11/11.
- [x] Install layout verified (headers, libs, CMake config/targets, pkg-config); external C consumer via `find_package`/`secnet::secnet`, direct shared and static link, pkg-config, and external C++ consumer.
- [x] Async META/FIN failure handling, state invariants and resource ownership documented and tested (`file_async_failures_tests`).
- [x] Windows publication security implemented with handle-based validation and atomic no-overwrite rename; `secnet_file_win_publish_tests.exe` passes under Wine (symlink reparse attributes hidden by Wine; native Windows runtime still required for full confirmation).
- [x] Large-file/size arithmetic verified (overflow-safe offsets, zero-length file, >4 GiB sparse sender limit) (`file_limits_tests`).
- [x] IPv4 and IPv6 discovery regression tests; hot-interface multicast verified in 0.3.1 on host Wi-Fi.
- [x] Bounded fuzz test in CTest; optional Clang libFuzzer harnesses and CI job present.
- [x] Cross-builds: MinGW Windows x86_64 TLS-off, aarch64 Linux TLS-off (pure-C hash), Android NDK arm64-v8a TLS-off PASS.
- [x] Native CI: macOS TLS-on 26/26 + pure-C 11/11; Windows MSVC/vcpkg TLS-on 9/9 portable suite (core_unit, file_win_publish, portable_integration with TLS/async file, op_cancel, mtls, relay_tls, session_close, sigpipe, fuzz_bounded).
- [x] CI workflow covers Linux TLS-on/off/pure-C, ASan, TSan, C/C++ consumers, C/API checks, MinGW cross, Wine test, aarch64 cross, bounded fuzz.
- [x] `git diff --check` clean; no generated binaries, secrets, or temporary files committed.
- [ ] Native Windows/macOS/Android/iOS runtime validation — BLOCKED (no hosts); documented.
- [ ] Two independent physical devices LAN validation — BLOCKED (hardware unavailable); procedure documented.
- [ ] Independent security audit / long-running fuzzing — DEFERRED.
- [ ] STUN/ICE/TURN — DEFERRED for 1.0.0 (D-001).

## Release decision
IMPLEMENTATION COMPLETE — VALIDATION INCOMPLETE: all 16 acceptance criteria for implementation
are met with local evidence; production validation on non-Linux native platforms and
two-device LAN remains external/blocked and is documented as such.
