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
| LAN discovery | `secnet_discovery_*` | Implemented, IPv4 broadcast | discovery is NOT authentication; IPv6/multicast not implemented |
| Messaging transport | `secnet_connection_send_frame/recv_frame`, `secnet_transfer_*` | Implemented | application protocol/message semantics belong to Securitor |
| File transfer | `secnet_file_*` | Implemented | blocking API; SHA-256 integrity + optional pin (1.1.0); hash is not sender identity |
| Relay | `secnet_relay_*`, `secnet_connection_connect_relay[_auth]` | Implemented | optional HMAC-SHA256 room auth (1.1.0); legacy pairing unauthenticated; no STUN/ICE/TURN |
| Reconnection | connection/session lifecycle | Implemented manual path | no automatic reconnect loop |
| Content encryption | NOT provided | BENC's responsibility | libsecnet never implements application content crypto |

## Defect found upstream and fixed
Securitor's blocker **B-002** reported two dependency-side issues at older libsecnet HEAD:
1. `-Werror=stringop-truncation` in `src/core/peer.c:197,201` — **fixed** in `f326d81`
   (`secnet_peer_get_info` now uses `memset` + `snprintf`; 64-char fingerprint is
   null-terminated correctly).
2. Integration tests hanging/timing out in Securitor's environment — not reproducible
   here: out-of-tree `git archive` export of current HEAD builds cleanly and
   `ctest` passes 28/28 for libsecnet 1.1.0. If Securitor still observes hangs, capture the
   failing test logs and environment (the fork/port based tests may be affected by
   sandboxed process/network restrictions).

## Verification performed (read-only use of Securitor sources)
- Compiled `securitor/src/infrastructure/secnet_adapter.cpp` unmodified against this
  repository's installed `include/` and static library:
  `g++ -std=c++17 -DSECURITOR_HAVE_SECNET=1 -Iinclude -I<securitor>/include -c ...` → PASS.
- Linked and ran a small driver calling `SecnetAdapter::status()`:
  `compiled=1 version=1.1.0`.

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

## Stable integration contract
- Ownership/lifetimes: see `docs/API_SPECIFICATION.md` and `docs/THREADING.md`.
- Single-threaded per Context; callbacks execute synchronously on the caller thread.
- Polling: async operations (TLS handshake/shutdown, async sends) advance only via
  `secnet_context_poll`; synchronous send/recv block with timeout.
- Authentication: peer is marked authenticated only after TLS verification and a
  certificate fingerprint is captured; application decides trust (CA, pinning, mTLS).
- Shutdown order: close/destroy sessions → connections → peers → TLS contexts →
  listeners → context (or rely on `secnet_destroy` cleanup order).
