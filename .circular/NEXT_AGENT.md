# NEXT_AGENT.md — Handoff for libsecnet v1.0.0

## Identity
- Repository: `ArdeshirV/secnet` (only this repo may be modified; BENC/Securitor read-only).
- Location: `/home/asohishn/Documents/Projects/C-C++/Plain C++/secnet`
- Branch: `main`; remote `origin` → `https://github.com/ArdeshirV/secnet.git`
- Version: `1.0.0` (tag `v1.0.0` pushed 2026-12-21, GitHub release published; ABI 2, 77 `SECNET_API` functions); previous tag `v0.3.2`.
- Baseline commit: `e167b04`.

## Completed (v1.0.0 mission)
- Stage 0: baseline verified (clean tree, origin/main synced, main 22/22, ASan 22/22, TSan 22/22, TLS-off 9/9).
- Stage 1: async transfer state machine completed and hardened (`src/core/file_async.c`), new `tests/unit/test_file_async_failures.c`; docs (API_SPECIFICATION, PROTOCOL) updated. Main 23/23, ASan 23/23, TSan 23/23, TLS-off 9/9.
- Stage 2: Windows handle-based file publication (reparse/containment, atomic no-overwrite rename), POSIX O_NOFOLLOW, `tests/unit/test_file_win_publish.c` passing under Wine; `SECNET_HASH_USE_OPENSSL` option (OFF for cross builds).
- Stage 3: overflow-safe offset arithmetic, zero-length async transfer, max_size and >4 GiB sparse checks; `tests/unit/test_file_limits.c`. Main/ASan/TSan 24/24, TLS-off 9/9, pure-C 9/9.
- Stage 4: IPv6/IPv4 discovery regression tests added (malformed IPv6 sweep, multi-peer dedupe, repeated start/stop cycles, invalid config); docs expanded.
- Stage 5: 77 symbols declared==exported verified; external C shared/static/pkg-config and external C++ consumer pass; CI extended (pure-C hash, TSan, aarch64, Wine, API check).
- Stage 6: bounded fuzz test (`tests/unit/test_fuzz_bounded.c`), libFuzzer harnesses (`tests/fuzz/`, `SECNET_BUILD_FUZZ`), CI fuzz job. Main/ASan/TSan 25/25, TLS-off 10/10, pure-C 10/10.
- Stage 7: version 1.0.0, docs EN/FA/CHANGELOG/RELEASE_CHECKLIST/SECURITY/ABI updated for v1.0.0 (ABI 2 unchanged).

## Remaining stages
- Stage 8: fresh-clone build/tests 25/25; annotated tag v1.0.0 pushed; GitHub release published and verified. Release assessment: v1.0.0 RELEASED — PRODUCTION VALIDATION INCOMPLETE.

## Blocked / Deferred
- BLOCKED: native Windows/macOS/Android/iOS runtime hosts; two physical devices.
- DEFERRED: STUN/ICE/TURN (D-001), independent security audit, long-running fuzzing.

## Environment notes
- Quote the repo path (contains spaces and `C++`). The `read` tool with `offset` misbehaves on this path — use `bash sed -n 'A,Bp'`.
- Never commit `fprintf` debug instrumentation.
- Build/test: `cmake -S . -B build && cmake --build build -j$(nproc) && ctest --test-dir build --output-on-failure`; sanitizer dirs `build-asan`/`build-tsan`; TLS-off `build-notls -DSECNET_WITH_TLS=OFF`.

## Release status (final)
- v1.0.0 is released and published: https://github.com/ArdeshirV/secnet/releases/tag/v1.0.0
- Classification: v1.0.0 RELEASED — PRODUCTION VALIDATION INCOMPLETE.
- Remaining work is external validation/delivery only (no known release-blocking implementation defects):
  - BLOCKED: native Windows/macOS/Android/iOS runtime; two physical devices.
  - DEFERRED: STUN/ICE/TURN, independent security audit, long-running fuzzing.
- Commands for external validation are documented in docs/PLATFORM_SUPPORT.md and docs/REAL_WORLD_VALIDATION.md.

## v1.0.1 status
- Tag v1.0.1 release on 1.0.1 commit; ABI 2 unchanged, 77 functions unchanged.
- CI: all 9 jobs green (linux, macos native, windows-native MSVC/vcpkg, mingw-cross, windows-wine, aarch64-cross, fuzz, android-ndk).
- Local: main/ASan/TSan 26/26; TLS-off/pure-C 11/11; install + C/C++ consumers + features example.
- Next external-only work: two-device LAN procedure; iOS Xcode/CMake build; Android emulator/device runtime; independent audit; long-running libFuzzer (manual: `cmake -DSECNET_BUILD_FUZZ=ON -DCMAKE_C_COMPILER=clang`, `-max_total_time=3600`).
