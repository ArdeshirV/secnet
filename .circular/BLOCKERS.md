# Blockers

None on Linux local development.
Stage 3 was previously stalled on transfer ACK deadlock + session teardown loop; both resolved (see JOURNAL).
External validation not available:
- Windows/macOS/Android/iOS build hosts/runners (cross-platform verification pending).
- Real LAN/Internet network tests; only loopback verified locally.
- No threading contract exists, so TSan/thread-safety verification deliberately not claimed.
