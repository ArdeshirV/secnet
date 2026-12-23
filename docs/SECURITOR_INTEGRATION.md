# Securitor Integration Support

Securitor is independent and read-only from this repository's perspective; no
Securitor or BENC file was modified.

## Requirement mapping

| Securitor requirement | libsecnet public API | Status | Limitation |
|---|---|---|---|
| Connection / TCP | `secnet_connect`, `secnet_listen`, `secnet_listener_accept`, `secnet_connection_*` | Implemented, verified loopback | single-threaded per Context |
| TLS | `secnet_tls_context_create`, `secnet_connection_start_tls`/`shutdown_tls`, `secnet_session_establish` | Implemented, verified loopback | TLS 1.3 only; no TLS-off fallback |
| Peer identity | `secnet_peer_*`, `secnet_peer_get_info`, `secnet_connection_tls_peer_fingerprint` | Implemented | `authenticated=1` only when a peer certificate fingerprint was captured; policy is application's |
| Session | `secnet_session_create/establish/close/destroy/get_state` | Implemented, verified | manual reconnect |
| LAN discovery | `secnet_discovery_*` | Implemented: IPv4 broadcast + IPv6 `ff02::1` multicast, dedupe/TTL | discovery is NOT authentication; interface selection uses first UP multicast-capable non-loopback interface; BSD/macOS same-host dual-instance not guaranteed |
| Messaging transport | `secnet_connection_send_frame/recv_frame`, `secnet_transfer_*` | Implemented | application protocol/message semantics belong to Securitor |
| File transfer | `secnet_file_*` | Implemented: blocking `secnet_file_run` and poll-driven async (`start_async`/`poll_async`/`pause_async`/`resume_async`) | SHA-256 integrity + optional pin; hash is not sender identity; `.part` resume with 0600 perms (POSIX) |
| Relay | `secnet_relay_*`, `secnet_connection_connect_relay[_auth]` | Implemented | optional HMAC-SHA256 room auth (SNRA, constant-time tag); replay of a captured handshake within the relay window possible (no nonce); legacy pairing unauthenticated; STUN Binding primitive only (`secnet_stun_binding`), no ICE/TURN |
| Reconnection | connection/session lifecycle | Implemented manual path | no automatic reconnect loop |
| Content encryption | NOT provided | BENC's responsibility | libsecnet never implements application content crypto |

## Defect found upstream and fixed
Securitor's blocker **B-002** reported two dependency-side issues at older libsecnet HEAD:
1. `-Werror=stringop-truncation` in `src/core/peer.c:197,201` — **fixed** in `f326d81`
   (`secnet_peer_get_info` now uses `memset` + `snprintf`; 64-char fingerprint is
   null-terminated correctly).
2. Integration tests hanging/timing out in Securitor's environment — not reproducible
   here: out-of-tree `git archive` export of current HEAD builds cleanly and
   `ctest` passes 31/31 for libsecnet 1.1.7. If Securitor still observes hangs, capture the
   failing test logs and environment (the fork/port based tests may be affected by
   sandboxed process/network restrictions).

## Verification performed (read-only use of Securitor sources)
- Compiled `securitor/src/infrastructure/secnet_adapter.cpp` unmodified against this
  repository's installed `include/` and static library:
  `g++ -std=c++17 -DSECURITOR_HAVE_SECNET=1 -Iinclude -I<securitor>/include -c ...` → PASS.
- Linked and ran a small driver calling `SecnetAdapter::status()`:
  `compiled=1 version=1.1.7`.

## Linkage guidance for Securitor's optional adapter
Securitor's CMake currently does:
`target_link_libraries(securitor_core PUBLIC "${SECNET_LIBRARY}")` with a raw
archive path. With TLS enabled, the static archive references OpenSSL symbols, so
raw linkage requires `ssl` and `crypto` (see below). Options:
1. Preferred: consume the installed CMake package:
   `find_package(secnet CONFIG REQUIRED)` + `target_link_libraries(... secnet::secnet)`
   (OpenSSL dependency is propagated automatically).
2. Or use pkg-config: `pkg-config --libs secnet` / `--static --libs secnet`
   (a relocatable `secnet.pc` is installed; `Requires.private: openssl`,
   `Libs.private: -lssl -lcrypto`).
3. Or when linking `${SECNET_LIBRARY}` directly, also link `OpenSSL::SSL OpenSSL::Crypto`.
4. Or build libsecnet with `-DSECNET_WITH_TLS=OFF` for the status-only adapter
   (raw link needs only `ws2_32` on Windows).

This is a build-integration matter in Securitor; libsecnet's public package
metadata is correct.

## Error propagation and recommended integration patterns
- **Never treat a zero/partial return as success**: check `secnet_status_t` and treat
  any non-`SECNET_OK` as failure; on timeout/IO the socket state may be `FAILED`/`CLOSED`.
- **Generic transfer** (`secnet_transfer_*`): `secnet_transfer_recv` returns
  `SECNET_ERR_LIMIT` for a chunk exceeding the declared total or `SECNET_ERR_INVALID_STATE`
  for zero-length/out-of-order chunks; the transfer state becomes `SECNET_XFER_FAILED`.
  `secnet_transfer_send` returns `SECNET_ERR_INVALID_STATE` if paused/terminal or the
  session connection is gone (state becomes FAILED). Always call
  `secnet_transfer_get_info()` to check `state` and `transferred`.
- **Async file transfer**: poll with `secnet_file_poll_async()` until state is
  `COMPLETED`/`FAILED`/`CANCELLED`; a non-OK poll return is terminal. `COMPLETED` means
  SHA-256 verified and the destination was published atomically. Terminal states reject
  further `poll_async` (FAILED/CANCELLED -> `INVALID_STATE`, COMPLETED -> `OK`).
  Do not call `secnet_file_destroy` from inside `progress_cb` (returns
  `INVALID_STATE`); cancel from callback is honored at the next chunk boundary.
- **Lifecycle order**: create context -> start -> connect/listen -> TLS/session
  establish (poll until callback/STATE) -> transfers -> close session ->
  `secnet_connection_close` -> destroy session/peer/TLS -> `secnet_destroy`
  (`secnet_destroy` frees remaining context-owned handles).
- **Peer trust**: `secnet_peer_info_t.authenticated` is 1 only when a peer certificate
  fingerprint was captured (client always verifies server chain/hostname; server side
  requires a client cert, i.e. mTLS). Compare `cert_fingerprint` with the expected
  SHA-256 pin in the application policy; do not rely on discovery for identity.
- **Timeouts**: all blocking calls take `timeout_ms` (0 = non-blocking for poll APIs);
  async operations advance only via `secnet_context_poll()`. Keep one thread per
  context.

## Stable integration contract
- Ownership/lifetimes: see `docs/API_SPECIFICATION.md` and `docs/THREADING.md`.
- Single-threaded per Context; callbacks execute synchronously on the caller thread.
- Polling: async operations (TLS handshake/shutdown, async sends) advance only via
  `secnet_context_poll`; synchronous send/recv block with timeout.
- Authentication: peer is marked authenticated only after TLS verification and a
  certificate fingerprint is captured; application decides trust (CA, pinning, mTLS).
- Shutdown order: close/destroy sessions → connections → peers → TLS contexts →
  listeners → context (or rely on `secnet_destroy` cleanup order).
