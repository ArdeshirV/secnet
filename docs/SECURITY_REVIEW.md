# Security Review — 1.1.7 (internal, not a third-party audit)

Scope: review of libsecnet 1.1.7 sources with sanitizers (ASan/UBSan, TSan),
GCC `-fanalyzer`, clang-tidy (`clang-analyzer-*`, `bugprone-*`), and manual code
reading. Not a substitute for an independent security audit or certification.

## Findings and status
| Severity | Area | Finding | Status |
|---|---|---|---|
| Medium | File transfer | Check-then-rename race allowed overwriting/racing a destination created between check and rename | Fixed: POSIX publishes `<name>.part` with `link()` (fails `EEXIST`); Windows publishes via `SetFileInformationByHandle(FileRenameInfo)` with `ReplaceIfExists=FALSE` after handle-based reparse/containment validation (`CreateFileW` + `FILE_FLAG_OPEN_REPARSE_POINT` + `GetFinalPathNameByHandleW`) |
| High | TLS/process safety | Peer disappearing mid-TLS write killed the calling process via SIGPIPE (OpenSSL socket BIO uses plain send) | Fixed: per-thread SIGPIPE block/consume around SSL_do_handshake/SSL_write/SSL_read/SSL_shutdown on Linux; SO_NOSIGPIPE on macOS; verified client exits cleanly with SECNET_ERR_IO |
| Medium | Peer/Session lifetime | `secnet_peer_destroy` freed an ESTABLISHED session even when a transfer/file transfer referenced it, leaving dangling `session` pointers | Fixed: destroy now rejects when any transfer/file transfer references a session of that peer; regression assert in `transfer_tests` |
| Medium | Cancel/TLS | Cancelling a TLS handshake left TLS attached to the connection, blocking future TLS/session use | Fixed: cancel frees TLS object; callback NULL-guarded |
| Medium | String handling | `secnet_peer_get_info` used `strncpy` without NUL termination for 64-char SHA-256 fingerprint | Fixed (`memset`+`snprintf`); detected under TSan build |
| Low | Frame send limit | Framed send accepted payload == max_message_size then failed in raw send | Fixed: payload+header <= max_message_size |
| Low | Relay | Poll watched only read readiness; stalled on backpressure; busy-spun when idle | Fixed: POLLOUT for backpressured halves; waits on listener when idle |
| Low | Discovery | `enable_broadcast=0` still broadcast | Fixed |
| Low | File sender | Short read silently shortened a chunk | Fixed: rejects `got != want` |
| Low | Integer math | Implicit signing/widening warnings in size arithmetic | Fixed with explicit size_t casts |
| Low | Symbol surface | 43 internal symbols exported from shared libs | Fixed: hidden visibility + `SECNET_API` default visibility; 78 public symbols verified by `api_symbols.txt` snapshot |
| Info | Discovery | Announcements unauthenticated (by design); spoofing possible | Documented; discovery is not authentication |
| Info | Relay | Legacy room pairing unauthenticated unless `auth_secret` is set (HMAC-SHA256 `SNRA`, constant-time tag compare) | Documented; auth implemented (SNRL/SNRA); shared secret has no per-connection nonce (replay of a captured handshake within the relay window is possible by design; documented) |
| Info | File transfer | SHA-256 integrity verification (FIN digest, optional pin) | Implemented (SHA-256 introduced in 1.0.x; verified end-to-end); hash is not sender authentication |
| Info | Resource limits | `max_connections`, `max_queued_bytes`, `max_message_size` (64 MiB hard frame cap), relay 16 pairs / 64 KiB buffers, discovery 64 peers, transfer <=1 MiB chunk / <=64 GiB total, file <=1 GiB default | Enforced; configurable limits validated |
| Info | Threading | Single-threaded per Context; no internal locks | Documented (THREADING.md) |
| Partial | NAT | STUN Binding (RFC 5389) implemented in 1.1.0 (`secnet_stun_binding`, source/transaction validation); ICE/TURN deferred; relay is not a NAT traversal solution | STUN Binding tested; ICE/TURN deferred per D-002 |

## Post-0.1.0 findings
| Severity | Area | Finding | Status |
|---|---|---|---|
| High | Async operation lifetime | Completion callbacks ran after the operation object was freed, so the documented callback-time `secnet_operation_cancel` caused a heap-use-after-free (ASan-confirmed) | Fixed 1.1.7: callbacks run while the op is valid, freed afterwards; documented lifetime contract |

## Verified controls
- TLS 1.3 only (OpenSSL 3.x); certificate verification cannot be disabled; hostname/IP/SAN checked; SNI; optional mTLS with `SSL_VERIFY_FAIL_IF_NO_PEER_CERT`; optional SHA-256 pinning; pin mismatch -> `SECNET_ERR_AUTH`.
- Filename validation rejects path separators, control chars, `.`/`..`; destination directory must exist; existing destination rejected (`SECNET_ERR_EXISTS`).
- All parser paths check frame lengths and enums before use; bounded allocations everywhere.
- No custom cryptographic primitives; content encryption remains the application's responsibility (BENC).

## 1.1.7 post-release fixes
- `secnet_tls_conn_attach`: client `server_name` validation read `memchr(..., 255)` past short strings; fixed to `strlen(name) >= 256` bound. No observable security impact beyond out-of-bounds read in caller-provided string.
- Blocking file sender honors `secnet_file_cancel` from the last chunk's progress callback.
- macOS portability: `getifaddrs` loopback detection, `_DARWIN_C_SOURCE`, `SO_REUSEPORT` same-port limitation documented.

## Static analysis (1.1.7)
- clang-tidy 23.1.6 (`clang-analyzer-*`, `bugprone-*`, `cert-*`) run over
  `src/core/*.c`, `src/transport/*.c`, `cli/main.c`: no memory-safety, UAF,
  double-free, or null-deref findings. Noted false positives/low-risk items:
  `memcpy` null-termination warnings on fixed-size binary protocol buffers,
  signed-bitwise warnings on byte masking, `snprintf` return-value notices, and
  a stream-analyzer warning on the pre-pass SHA-256 `fread` loop (EOF is
  checked via `got == 0` + `ferror`). No code changes required.

## Residual risks (documented)
- No independent security audit. Bounded local fuzzing (see `docs/FUZZING.md` for
  campaign evidence: 70.4M frame-parser and 57.3M file-parser executions with no
  findings): deterministic sweeps
  (`fuzz_bounded_tests`: 20k frame decode/encode inputs, 20k random + exhaustive
  byte-range filename validation, 5k hex decoders) run in every CTest matrix; optional
  Clang libFuzzer harnesses (`tests/fuzz/fuzz_frame.c`,
  `tests/fuzz/fuzz_file_parse.c`; build with `-DSECNET_BUILD_FUZZ=ON`, run
  `-max_total_time=60`) run in CI. Long-running fuzzing is an optional procedure,
  not part of the default cycle.
- Windows publication helpers are handle-based and pass under Wine; native Windows symlink/junction runtime validation is still BLOCKED (Wine hides reparse attributes).
- No rate limiting beyond connection/queue/peer caps; a trusted-peer DoS (slow receiver) can hold a blocked synchronous call until timeout.
- Discovery is unauthenticated; legacy relay pairing (no `auth_secret`) is unauthenticated. Use relay `auth_secret` and normal TLS session establishment.
