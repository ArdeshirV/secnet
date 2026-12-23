# Security Review Package (for independent audit)

This package summarizes material an external reviewer needs to assess
libsecnet 1.1.8. It is **not** an independent audit.

## Scope and architecture
- C11 library: contexts, TCP/IPv4/IPv6 sockets, TLS 1.3 (OpenSSL 3.x),
  peers/sessions, framed messaging, generic transfer, blocking + async file
  transfer, LAN discovery (IPv4 broadcast + IPv6 ff02::1), opaque relay with
  optional HMAC-SHA256 room auth, RFC 5389 STUN Binding client.
- Single-threaded per `secnet_context_t`; independent contexts per thread.
- See `docs/ARCHITECTURE.md`, `docs/API_REFERENCE.md` (78 functions),
  `docs/PROTOCOL.md`.

## Threat model / trust boundaries
- **Peer input is untrusted**: frame headers/payloads, META/RESUME/DATA/FIN/
  ERR, discovery datagrams, relay handshakes and forwarded bytes, STUN
  responses.
- **Local filesystem is semi-trusted**: destination directory may contain
  symlinks/junctions; attacker may race file creation.
- **TLS trust** is configured by the caller (CA, hostname/SNI, optional
  pinned SHA-256 fingerprint, optional client cert). Library enforces TLS 1.3
  and always verifies chain/hostname; pinning uses constant-time compare.
- **Relay** is untrusted for confidentiality (end-to-end TLS remains); relay
  auth HMAC protects room membership only; tag compare is constant-time.
- **STUN** server is untrusted: responses validated for type, magic cookie,
  transaction ID, attribute bounds; transaction ID from OS CSPRNG; foreign
  responses ignored.

## Cryptographic dependencies
- OpenSSL 3.x for TLS 1.3, SHA-256, HMAC-SHA256 (or bundled pure-C
  SHA-256/HMAC when TLS is off / `SECNET_HASH_USE_OPENSSL=OFF`). No
  custom cryptographic primitives. Randomness for STUN transaction IDs:
  `/dev/urandom` (POSIX) or `BCryptGenRandom` (Windows).

## Key safety properties (with evidence)
| Property | Mechanism | Evidence |
|---|---|---|
| No unverified file publication | SHA-256 verified in VERIFYING before publish | `file_async_failures_tests`, `file_limits_tests`, `file_async_portable_tests` |
| No silent overwrite | `linkat` no-overwrite (POSIX) with `renameat2(RENAME_NOREPLACE)` fallback on Linux/Android when hard links are denied; `SetFileInformationByHandle` `ReplaceIfExists=FALSE` + reparse/containment checks (Windows) | `file_tests`, `file_win_publish_tests` |
| Path traversal rejected | `secnet_file_filename_safe` (no separators/control/`.`/`..`) | `fuzz_bounded_tests`, `fuzz_file_parse`, `file_limits_tests` |
| Frame bounds | 8-byte header, payload hard cap 64 MiB, frame decode fail-closed | `frame_errors_tests`, libFuzzer frame parser |
| Integer safety | 64-bit sizes; overflow-safe offset comparisons | `file_limits_tests` (near-UINT64_MAX, >4 GiB sparse) |
| Reentrancy/cancel safety | callbacks cannot destroy active transfers; cancel honored | `reentrancy_tests`, `op_cancel_tests` |
| No SIGPIPE death | `MSG_NOSIGNAL`/`SO_NOSIGPIPE` + signal guard | `sigpipe_tests` |
| TLS verification | TLS 1.3, chain + hostname + optional pin (constant-time) | `tls_tests`, `mtls_tests`, `relay_tls_tests` |
| STUN parser robustness | bounds/transaction validation | `stun_tests` |

## Memory/resource assumptions
- All handles registered with context and freed by `secnet_destroy`.
- Buffers bounded by chunk size (file) / 64 KiB per relay half / frame cap.
- Sanitizers: ASan/UBSan and TSan clean on Linux x86_64 (31 tests).
- Static analysis: clang-tidy analyzer/bugprone/cert — no memory-safety
  findings (`docs/SECURITY_REVIEW.md`).

## Fuzzing
- CI libFuzzer targets: frame parser (70.4M execs), file parser (57.3M execs),
  0 findings (`docs/FUZZING.md`). Bounded deterministic sweeps in every CTest.
- Not covered by in-process fuzzers: STUN packet parser (unit tests only),
  relay handshake parser (deterministic malformed-handshake sweeps), discovery
  parser (pseudo-random IPv4/IPv6 sweeps).

## Secret lifecycle
- Pure-C HMAC-SHA256 wipes key, ipad/opad and inner-hash buffers from the stack
  after use (`hmac_zero`).
- Relay clears `auth_key` via volatile write before freeing the relay; the
  caller-provided `auth_secret` string remains caller-owned.
- TLS private keys and trust stores are owned by OpenSSL; no copies are made by
  libsecnet. TLS pinned fingerprints are public values.

## Residual risks / known limitations
- No independent audit; no formal certification; no FIPS claims.
- Discovery/relay/STUN are not authentication protocols; TLS is the security
  boundary.
- Windows/macOS hosts tested in CI for portable subset; native device/LAN
  validation outstanding.
- ICE/TURN not implemented; STUN Binding only.
- Long-running fuzzing not performed.

## Questions for an independent auditor
1. Does any path reach file publication (POSIX `linkat`, Windows
   `SetFileInformationByHandle`) without a successful SHA-256 verification of
   the full declared byte count (including optional `expected_sha256` pin)?
2. Can a peer-controlled filename escape the destination directory or be
   interpreted as a path/symlink/junction on POSIX or Windows?
3. Can a malformed META/RESUME/DATA/FIN/ERR frame cause out-of-bounds access,
   integer overflow in offset/total arithmetic, or unbounded allocation?
4. Is the TLS 1.3 verification always enforced for clients (chain + hostname/IP
   + optional pin) and is the pin comparison constant-time? Can any fallback
   disable verification?
5. Does `secnet_session_close`/`secnet_connection_close`/`secnet_destroy` leave
   dangling callbacks or skip operation callbacks? Are double-close and
   callback-reentrancy paths safe?
6. Can a STUN response with a matching transaction ID but a different source
   address/port, malformed attributes, or a spoofed error message mislead the
   client?
7. Are relay room auth tags compared constant-time, and are legacy unauthenticated
   rooms only accepted when no secret is configured? Is the documented lack of
   per-connection nonce acceptable for the threat model?
8. Are discovery announcements treated only as hints (never authentication), and
   can malformed discovery packets crash or exhaust the peer table?
9. Are resource limits (frame size, transfer total, relay buffers/pairs,
   discovery peers, queued bytes) enforced before allocation and cannot be
   bypassed?
10. Are sensitive buffers (HMAC pads, relay auth key) cleared on all paths, and
    are there any secret leaks in logs/errors?
11. Does the test/fuzz/build evidence support the documented platform claims
    (distinguishing cross-build vs native CI vs physical device)?
12. Are any deferred items (ICE/TURN, iOS/Android runtime, two-device LAN,
    independent audit) described without overstating capability?

## Reviewer entry points
- Public header: `include/secnet/secnet.h`
- Parsers: `src/transport/frame.c`, `src/core/file.c` (META/FIN/ERR),
  `src/core/file_async.c`, `src/core/discovery.c`, `src/core/relay.c`,
  `src/core/stun.c`, `src/transport/tls.c`
- Tests: `tests/unit/`, `tests/integration/`; harnesses: `tests/fuzz/`
- Build: `cmake -S . -B build && cmake --build build && ctest --test-dir build`
