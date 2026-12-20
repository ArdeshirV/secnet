# Blockers

None on Linux local development.
Stage 3 was previously stalled on transfer ACK deadlock + session teardown loop; both resolved (see JOURNAL).
External validation not available:
- Windows/macOS/Android/iOS build hosts/runners (cross-platform verification pending).
- Real LAN/Internet network tests; only loopback verified locally.
- No threading contract exists, so TSan/thread-safety verification deliberately not claimed.

## Transient (2026-12-20)
- GitHub API (`api.github.com/graphql`) returned "connection reset by peer" repeatedly when publishing release notes for v0.2.11. Commit and annotated tag v0.2.11 (449345c -> 12e16ab) were pushed and verified with `git ls-remote`. Re-run: `gh release create v0.2.11 --title "libsecnet 0.2.11" --notes "..."` when connectivity is stable.
