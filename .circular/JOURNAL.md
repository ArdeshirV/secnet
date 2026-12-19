# Journal

## 2026-12-19 — Initial cycle
- Inspected repo: only `.gitignore` (C/C++ build artifacts) and `LICENSE` (LGPL-2.1); branch `main`, clean, single commit `b6b00fb`.
- Toolchain: cmake 4.2.3, GCC 15.2.0, OpenSSL 3.5.5 present.
- Created include/secnet/secnet.h, src/internal/secnet_internal.h, src/core/error.c, src/core/context.c.
- Created CMakeLists.txt with static/shared targets, install/export, CTest.
- Created tests/unit/test_core.c covering version, config validation, lifecycle, double start/stop, null args, event counts.
- Docs: README.md, README.md.fa, docs/ARCHITECTURE.md, docs/REQUIREMENTS.md, docs/API_SPECIFICATION.md, docs/ROADMAP.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md.
- Build and tests: see TESTS.md.
- Next: TCP transport.

## 2026-12-19 — CMake sanitizer fix
- ASan shared-lib link failed (non-PIC objects, missing link flags). Added POSITION_INDEPENDENT_CODE and sanitizer link options for shared target; rebuilt and re-ran regular + ASan tests: PASS. Install check PASS.
