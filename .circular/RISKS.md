# Risks

- **R-1 Relay trust**: legacy relay without `auth_secret` accepts unauthenticated room pairing; deploy with `auth_secret` and TLS end-to-end.
- **R-2 Discovery spoofing**: SNPD announcements are unauthenticated; only use as candidate endpoints, always connect + verify TLS peer.
- **R-3 File integrity vs sender identity**: SHA-256 detects corruption/incomplete content, not a malicious sender; sender identity relies on TLS verification/pinning.
- **R-4 Blocking APIs**: synchronous file/transfer calls block the calling thread until completion or timeout; use separate contexts/threads for concurrency.
- **R-5 Single-threaded context**: no internal locks; no concurrent access to one Context.
- **R-6 Platform gaps**: Windows/macOS/mobile runtime untested; POSIX link-based publish is not used on Windows (check-then-rename window).
- **R-7 No formal audit/fuzzing**: static analyzers and sanitizers pass; independent review still advisable before broad production use.
