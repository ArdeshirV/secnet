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

## Remaining stages
- Stage 2 Priority B: Windows filesystem publication security (handle-based validation, reparse point/junction rejection, no-overwrite atomic publish, containment; native Windows tests if possible; MinGW cross-build is compile-only).
- Stage 3 Priority C: large-file/offset arithmetic audit (empty file, >4 GiB arithmetic checks, bounded memory, backpressure, short reads/writes, EINTR).
- Stage 4 Priority D: IPv6/IPv4 discovery regression (multiple interfaces, interface disappearance, scope IDs, repeated discovery, duplicate announcements).
- Stage 5 Priority E/G: cross-platform matrix, API/ABI inventory, external C/C++ consumers, packaging.
- Stage 6 Priority H/I: focused fuzz targets + bounded sweeps, CI workflow updates, sanitizers.
- Stage 7 Priority J: docs (README EN/FA, API, architecture, protocol, lifecycle, publication security, platform matrix, limitations) and Circular records; release candidate.
- Stage 8: v1.0.0 release after acceptance criteria and release-blocking defects resolved.

## Blocked / Deferred
- BLOCKED: native Windows/macOS/Android/iOS runtime hosts; two physical devices.
- DEFERRED: STUN/ICE/TURN (D-001), independent security audit, long-running fuzzing.

## Environment notes
- Quote the repo path (contains spaces and `C++`). The `read` tool with `offset` misbehaves on this path — use `bash sed -n 'A,Bp'`.
- Never commit `fprintf` debug instrumentation.
- Build/test: `cmake -S . -B build && cmake --build build -j$(nproc) && ctest --test-dir build --output-on-failure`; sanitizer dirs `build-asan`/`build-tsan`; TLS-off `build-notls -DSECNET_WITH_TLS=OFF`.
