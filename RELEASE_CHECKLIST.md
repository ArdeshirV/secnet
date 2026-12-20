# Release Checklist — libsecnet 0.2.26

Version: `0.2.26` (first public 0.1.x, unreleased line). ABI version: `1`.

## Gate status (2026-12-20)
- [x] Public API declarations match implementations: 69/69 `SECNET_API` functions implemented; shared libs export exactly 69 symbols.
- [x] Header compiles as C11 and C++17 with warnings-as-errors.
- [x] Version string consistent: `SECNET_VERSION_STRING`, CMake `project(VERSION)`, package version file, pkg-config, docs.
- [x] Static + shared builds; Debug + Release builds (tests keep assertions via `-UNDEBUG`).
- [x] TLS-on and TLS-off (`-DSECNET_WITH_TLS=OFF`) builds.
- [x] ASan/UBSan 19/19 PASS; TSan 19/19 PASS; TLS-off 9/9 PASS.
- [x] Install layout verified (headers, libs, CMake config/version/targets, pkg-config).
- [x] External consumer built/run from installed prefix with `find_package(secnet CONFIG REQUIRED)` + `secnet::secnet`.
- [x] Packaging metadata propagates OpenSSL (`INTERFACE_LINK_LIBRARIES`, pkg-config `Requires.private: openssl`, `Libs.private: -lssl -lcrypto`).
- [x] Docs updated to implemented state: README (EN/FA), CHANGELOG, SECURITY, docs/{ARCHITECTURE, API_SPECIFICATION, ABI_POLICY, REQUIREMENTS, ROADMAP, PLATFORM_SUPPORT, THREADING, REAL_WORLD_VALIDATION, SECURITOR_INTEGRATION, SECURITY_REVIEW}.
- [x] Security review completed with findings fixed/documented (docs/SECURITY_REVIEW.md); no known critical defects.
- [x] Securitor integration verified read-only (adapter compiles + runs; B-002 stringop-truncation fixed; linkage guidance documented).
- [x] Out-of-tree export of HEAD builds clean and passes 19/19.
- [x] Static analysis: GCC -fanalyzer clean; clang-tidy no high-signal findings.
- [x] `git diff --check` clean; no generated artifacts or secrets committed.
- [x] Cross-builds MinGW Windows x86_64 and aarch64 Linux (TLS off) PASS.
- [ ] Two independent physical devices runtime validation — NOT AVAILABLE on this host; reproducible procedure documented (docs/REAL_WORLD_VALIDATION.md). Treated as documented limitation for 0.2.26, not a blocker for an unreleased-line first tag.
- [ ] Windows/macOS/Android/iOS runtime — NOT VERIFIED; documented honestly.
- [ ] Real LAN/WAN, STUN/ICE/TURN — deferred; documented.

## Decision
All mandatory technical gates pass. Release 0.2.26 as an annotated tag with
source only; publish no platform-specific binary artifacts (none built/verified
for the release beyond the Linux test host).

## Post-release / future triggers
- Re-open STUN/ICE/TURN when Securitor needs direct Internet P2P (DECISIONS D-001).
- Re-open non-blocking file transfer when UI responsiveness or large-transfer
  cancellation requires it.
- Re-open mobile lifecycle when Android/iOS integration begins.
- Run two-device validation when a second host is available.
