# State
- Version: 0.3.2 (released 2026-12-21, annotated tag v0.3.2; ABI 2), working toward v1.0.0.
- Repository: ArdeshirV/secnet, branch main; Stage 0 baseline commit e167b04; working tree has Stage 1 changes to commit.
- Stage 1 COMPLETE: async META/FIN-stage failure handling, state invariants, one-step polls, partial-frame retention, pause/resume state restore, cancel in all non-terminal states, lost-final-ACK handling, publish-once guard; docs updated; 23 tests.
- Stage 2 COMPLETE: Windows handle-based publication security (reparse/containment check, atomic no-overwrite rename), POSIX O_NOFOLLOW; Windows publication test passes under Wine (symlink attrs hidden under Wine); SECNET_HASH_USE_OPENSSL cross-build fix.
- Stage 3 COMPLETE: 64-bit/overflow-safe receiver offset arithmetic, zero-length async transfer, max_size limits, >4 GiB sparse sender size check (`tests/unit/test_file_limits.c`).
- Verified: Linux x86_64 main 24/24; ASan/UBSan 24/24; TSan 24/24; TLS-off 9/9; TLS-off pure-C hash 9/9; MinGW TLS-off cross-build + Wine publication test PASS; aarch64 TLS-off cross-build BUILT.
- Next stages: 4 IPv6/transport regression; 5 cross-platform/API; 6 fuzz/CI; 7 docs/RC; 8 v1.0.0 release.
- Blockers: two physical devices; native Windows/macOS/Android/iOS runtime hosts.
- Deferred: STUN/ICE/TURN, independent audit, long-running fuzzing.
