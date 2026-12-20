# Security

## Current scope (0.2.25, unreleased)
Implemented transport and security features, verified on Linux loopback only:
- TLS 1.3 via OpenSSL 3.x, TLS1.3 min/max, verification enabled by default (chain, hostname, IP SAN, SNI). Verification is never disabled.
- Optional mutual TLS: client certificate/key; server `require_client_cert` with explicit CA trust (SSL_VERIFY_PEER|SSL_VERIFY_FAIL_IF_NO_PEER_CERT).
- Optional SHA-256 certificate fingerprint pinning (`pinned_fingerprint`); mismatch fails handshake with `SECNET_ERR_AUTH`.
- Peer authentication state is bound only when a verified peer certificate fingerprint was captured; otherwise the peer remains unauthenticated.
- Framing fail-closed: invalid frame headers, oversized declared lengths, or timeouts after partial frames mark the connection failed (`SECNET_CONN_FAILED`) so malformed input cannot resynchronise the stream silently.
- File integrity: sender sends complete-file SHA-256 in FIN; receiver verifies (resume-aware) and rejects mismatches (`SECNET_ERR_INTEGRITY`); optional `expected_sha256` pin; result hash in `secnet_file_info_t.sha256`. A hash is not sender authentication.
- File transfer safety: caller-provided destination directory, filename validation (no path separators, control chars, `.`/`..`), no silent overwrite, `.part` temp file + atomic publish (`linkat` on POSIX with `openat(O_NOFOLLOW)`/`fstatat` so symlinked `.part` or destinations are rejected; Windows check-then-rename), max-size and chunk-size limits.
- LAN discovery is NOT authentication: announcements are unauthenticated UDP broadcasts; discovered endpoints must go through normal connect + TLS session establishment.
- Relay forwards opaque encrypted bytes only; TLS remains end-to-end. Relay rooms can be authenticated with a shared secret (`auth_secret`; HMAC-SHA256 `SNRA` handshake, `secnet_connection_connect_relay_auth`); legacy `SNRL` pairing is accepted only when the relay is configured without a secret and is unauthenticated.
- Single-threaded per Context; no concurrent access support (`docs/THREADING.md`).

## Responsibilities
- Applications decide trust policy (CA, pinning, mTLS); libsecnet exposes mechanisms but does not invent identity protocols.
- Content encryption belongs to applications and the independent `libbenc` project; libsecnet does not implement application-level content encryption or custom cryptographic primitives.
- STUN/ICE/TURN and full NAT traversal are deferred; do not expose relays to untrusted networks without application-level room authentication.

## Reporting
Report suspected vulnerabilities privately to the repository maintainers; do not open public issues with exploit data.

## Limitations
No security audit has been performed. Loopback tests only; real network/WAN, Windows/macOS/mobile runtimes, thread-safety/TSan not verified. Claim only what `.circular/TESTS.md` and `docs/PLATFORM_SUPPORT.md` support.
