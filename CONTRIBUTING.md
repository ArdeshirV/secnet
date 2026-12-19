# Contributing

Build and test:

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

Rules:
- C11, public C ABI, opaque handles only in public headers.
- Keep warnings-as-errors clean.
- Update `.circular/PLAN.md`, `STATE.md`, `JOURNAL.md`, and `TESTS.md` with verified changes.
- Do not add unrequested dependencies. No dependency on `libbenc` or Securitor.
- Preserve existing user changes; do not force-push or rewrite shared history.
