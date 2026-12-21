# State
- Version: 0.3.2 (released 2026-12-21, annotated tag v0.3.2; ABI 2), working toward v1.0.0.
- Repository: ArdeshirV/secnet, branch main; Stage 0 baseline commit e167b04; working tree has Stage 1 changes to commit.
- Stage 1 COMPLETE: async META/FIN-stage failure handling, state invariants, one-step polls, partial-frame retention, pause/resume state restore, cancel in all non-terminal states, lost-final-ACK handling, publish-once guard; docs updated; 23 tests.
- Verified: Linux x86_64 main 23/23; ASan/UBSan 23/23; TSan 23/23; TLS-off 9/9.
- Next stages: 2 Windows filesystem publication security; 3 large-file robustness; 4 IPv6/transport regression; 5 cross-platform/API; 6 fuzz/CI; 7 docs/RC; 8 v1.0.0 release.
- Blockers: two physical devices; native Windows/macOS/Android/iOS runtime hosts.
- Deferred: STUN/ICE/TURN, independent audit, long-running fuzzing.
