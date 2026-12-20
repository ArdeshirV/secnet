# State
- Version: 0.1.1 (released 2026-12-20, annotated tag v0.1.1; v0.1.0 superseded)
- Stage: Stages 1-10 COMPLETE (all roadmap stages through CI/packaging/docs); M1/M2/M3/T-007 VERIFIED.
- Implemented: core API, POSIX + Windows socket layers, framing codec, async poll/send/cancel/backpressure/deadlines/registry limits, TLS 1.3 via OpenSSL 3.x, Peer/Session lifecycle with registry, proper resource cleanup, generic framed transfer engine (DATA/ACK, chunking, progress, cancel/pause/resume).
- Verified (clean rebuild 2026-12-20): Linux GCC -Werror CTest 12/12 PASS; ASan/UBSan 12/12 PASS; TSan 12/12 PASS; TLS-off 6/6 PASS; install+consumer PASS; MinGW/aarch64 cross-builds PASS.
- Platform: Linux x86_64 FUNCTIONALLY VERIFIED; Linux aarch64 and Windows x86_64 MinGW BUILT (TLS off, cross, not runtime-tested); macOS/Android/iOS NOT VERIFIED. See docs/PLATFORM_SUPPORT.md.
- NOT_TESTED: multi-threaded access (TSan build passes but tests use processes); cross-platform TLS; real network TLS (loopback only); transfer loss/resume recovery.
- Progress: Stage B API/ABI audit complete (69/69 exported, docs/ABI_POLICY.md); Stage C Release-mode test fix (-UNDEBUG), Debug/Release/static-only/install verified; Stage D single-host + interface-IP validation + netcheck tool (no second physical device available -> two-device NOT TESTED); Stage F Securitor requirement mapping and read-only adapter verification (docs/SECURITOR_INTEGRATION.md), pkg-config added. Next: Stage H security review, release checklist, Stage I release decision; 0.1.0 still UNRELEASED.
