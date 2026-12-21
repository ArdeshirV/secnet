# NEXT_AGENT.md — Handoff for libsecnet v1.0.0

## Identity
- Repository: `ArdeshirV/secnet` (only this repo may be modified; BENC/Securitor read-only).
- Location: `/home/asohishn/Documents/Projects/C-C++/Plain C++/secnet`
- Branch: `main`; remote `origin` → `https://github.com/ArdeshirV/secnet.git`
- Version: `0.3.2` (tag `v0.3.2`, ABI 2, 77 `SECNET_API` functions); the mission target is `v1.0.0`.
- Baseline commit: `e167b04`.

## Completed (v1.0.0 mission)
- Stage 0: baseline verified (clean tree, origin/main synced, main 22/22, ASan 22/22, TSan 22/22, TLS-off 9/9).
- Stage 1: async transfer state machine completed and hardened (`src/core/file_async.c`), new `tests/unit/test_file_async_failures.c`; docs (API_SPECIFICATION, PROTOCOL) updated. Main 23/23, ASan 23/23, TSan 23/23, TLS-off 9/9.
- Stage 2: Windows handle-based file publication (reparse/containment, atomic no-overwrite rename), POSIX O_NOFOLLOW, `tests/unit/test_file_win_publish.c` passing under Wine; `SECNET_HASH_USE_OPENSSL` option (OFF for cross builds).
- Stage 3: overflow-safe offset arithmetic, zero-length async transfer, max_size and >4 GiB sparse checks; `tests/unit/test_file_limits.c`. Main/ASan/TSan 24/24, TLS-off 9/9, pure-C 9/9.
- Stage 4: IPv6/IPv4 discovery regression tests added (malformed IPv6 sweep, multi-peer dedupe, repeated start/stop cycles, invalid config); docs expanded.
- Stage 5: 77 symbols declared==exported verified; external C shared/static/pkg-config and external C++ consumer pass; CI extended (pure-C hash, TSan, aarch64, Wine, API check).
- Stage 6: bounded fuzz test (`tests/unit/test_fuzz_bounded.c`), libFuzzer harnesses (`tests/fuzz/`, `SECNET_BUILD_FUZZ`), CI fuzz job. Main/ASan/TSan 25/25, TLS-off 10/10, pure-C 10/10.

## Remaining stages
- Stage 7 Priority J: docs (README EN/FA, API, architecture, protocol, lifecycle, publication security, platform matrix, limitations) and Circular records; release candidate.
- Stage 8: v1.0.0 release after acceptance criteria and release-blocking defects resolved.

## Blocked / Deferred
- BLOCKED: native Windows/macOS/Android/iOS runtime hosts; two physical devices.
- DEFERRED: STUN/ICE/TURN (D-001), independent security audit, long-running fuzzing.

## Environment notes
- Quote the repo path (contains spaces and `C++`). The `read` tool with `offset` misbehaves on this path — use `bash sed -n 'A,Bp'`.
- Never commit `fprintf` debug instrumentation.
- Build/test: `cmake -S . -B build && cmake --build build -j$(nproc) && ctest --test-dir build --output-on-failure`; sanitizer dirs `build-asan`/`build-tsan`; TLS-off `build-notls -DSECNET_WITH_TLS=OFF`.
