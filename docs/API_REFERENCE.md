# API Reference (libsecnet 1.1.8+; 78 functions with STUN)

Complete per-function reference for the `SECNET_API` functions in
`include/secnet/secnet.h`. All functions use the C ABI; the header is C11 and
C++17 compatible. Error returns are `secnet_status_t` values unless noted.

## General contracts
- **Threading**: single-threaded per `secnet_context_t`; all calls for a context,
  its connections, peers, sessions, transfers, file transfers, discovery and
  relay handles run on one thread. Independent contexts on different threads are
  supported (see `docs/THREADING.md`).
- **Ownership**: handles are owned by the caller and must be released with the
  matching close/destroy call. Every handle is also registered with its
  `secnet_context_t`: `secnet_destroy(ctx)` cleans up all remaining relays,
  discoveries, file transfers, transfers, connections, sessions, peers and
  listeners belonging to the context. After `secnet_destroy` all those handles
  are invalid and must not be used or destroyed again (no-op-safe calls are
  still guarded by magic checks, but do not rely on that).
- **Buffers**: input payloads are borrowed for the duration of the call; output
  buffers are caller-provided and written only up to the documented capacity.
- **Null/invalid handles**: every function returns `SECNET_ERR_INVALID_ARGUMENT`
  for NULL required pointers and `SECNET_ERR_INVALID_STATE` for destroyed or
  invalid handles where a handle is required.
- **Error precedence**: argument validation happens before I/O; state errors
  before network I/O; network errors map to `TIMEOUT`, `AGAIN`, `IO`, `AUTH`,
  `INTEGRITY`, `EXISTS`, `LIMIT`.

## Version and lifecycle
| Function | Purpose | Notes |
|---|---|---|
| `secnet_version()` | Library version string ("1.1.8") | Never NULL. |
| `secnet_abi_version()` | ABI number (2) | Stable across 1.0.x. |
| `secnet_status_string(st)` | Human-readable name of a status code | Never NULL; unknown codes return "UNKNOWN". |
| `secnet_config_init(cfg)` | Default config (`max_connections`, `max_queued_bytes`, etc.) | Must be called before `secnet_create`. |
| `secnet_create(cfg, &ctx)` | Allocates and initializes a context | `NOMEM`/`INVALID_ARGUMENT`; no sockets yet. |
| `secnet_start(ctx)` | Initializes network backend | Idempotent/`INVALID_STATE` on stopped context after stop. |
| `secnet_stop(ctx)` | Stops context and closes owned network state | Caller closes connections first. |
| `secnet_get_state(ctx)` | `secnet_state_t` | `SECNET_STATE_*`. |
| `secnet_destroy(ctx)` | Frees the context and closes/destroys every handle registered with it | Allowed in any state; handles become invalid. |
| `secnet_set_event_callback(ctx, cb, ud)` | Event callback for lifecycle notifications | Callback runs on context thread; NULL clears. |
| `secnet_context_poll(ctx, timeout_ms)` | Drives non-blocking operations (async sends, TLS steps) | `timeout_ms == 0` non-blocking; bounded by timeout. |

## Framing
| Function | Purpose | Notes |
|---|---|---|
| `secnet_frame_encode(hdr, out, cap, &out_len)` | Encodes 8-byte header | Fails `NOMEM`/`LIMIT` if cap too small or payload too large; validation before write. |
| `secnet_frame_decode(buf, len, &hdr, &consumed)` | Validates and decodes header | Rejects bad version/oversized payload (`UNSUPPORTED`/`LIMIT`); `consumed` includes header only. |

## TCP connections
| Function | Purpose | Notes |
|---|---|---|
| `secnet_listen(ctx, endpoint, backlog, &listener)` | Binds IPv4/IPv6 TCP listener | Endpoint host must be NUL-terminated within `SECNET_HOST_MAX`; empty host binds any; invalid port/address rejected. |
| `secnet_listener_accept(listener, timeout_ms, &conn)` | Accepts one connection | Blocks up to timeout; `TIMEOUT`. |
| `secnet_listener_close(listener)` | Closes listener and frees handle | Invalidates handle. |
| `secnet_connect(ctx, endpoint, timeout_ms, &conn)` | Non-blocking TCP connect with timeout | Resolves host; IPv4/IPv6; peer name stored on connection. |
| `secnet_connection_send(conn, data, len, timeout_ms, &sent)` | Blocks until len sent or timeout | `sent` may be partial on timeout/error. |
| `secnet_connection_recv(conn, buf, cap, timeout_ms, &got)` | Reads up to cap bytes | `0` bytes with OK only when peer closed cleanly. |
| `secnet_connection_state(conn)` | `CLOSED`/`CONNECTING`/`OPEN`/`FAILED` | |
| `secnet_connection_close(conn)` | Closes connection, fails pending operations | Sessions/peers referencing it see connection closed. |
| `secnet_connection_send_frame(conn, flags, payload, len, timeout_ms, &flen)` | Sends one framed message | `LIMIT` when the frame exceeds `config.max_message_size` (default 16 MiB; hard cap 64 MiB in `secnet_frame_encode`). |
| `secnet_connection_recv_frame(conn, payload, cap, timeout_ms, &hdr, &plen)` | Receives one framed message | `plen` overflow/limit errors leave connection failed (fail-closed). |
| `secnet_connection_send_async(conn, data, len, timeout_ms, cb, ud, &op)` | Queues asynchronous send | Bounded by `max_queued_bytes` (backpressure); `op` cancelable. |
| `secnet_connection_send_message(conn, data, len, timeout_ms)` | Framed message with flag `0x10` | Size limit same as frame payload. |
| `secnet_connection_recv_message(conn, buf, cap, timeout_ms, &len)` | Receives next framed message | Reads one frame; returns `SECNET_ERR_INVALID_STATE` (and `*out_len = 0`) if the frame flag is not `0x10`. `send_message` rejects zero-length messages. |
| `secnet_operation_cancel(op)` | Cancels pending async operation | Callback invoked once with `CANCELLED`. |

## TLS 1.3
| Function | Purpose | Notes |
|---|---|---|
| `secnet_tls_config_init(cfg)` | Defaults | |
| `secnet_tls_context_create(cfg, &tls_ctx)` | Creates TLS 1.3 client/server context | TLS 1.3 only; client verifies chain + hostname/IP; optional mTLS (`require_client_cert` server, client cert/key); optional SHA-256 fingerprint pin. |
| `secnet_tls_context_destroy(tls_ctx)` | Frees context | Connections using it must be closed first. |
| `secnet_connection_start_tls(conn, tls_ctx, server_name, timeout_ms, cb, ud, &op)` | Performs TLS 1.3 handshake | Client requires non-empty server_name (SNI/verification, max 255); `AUTH` on cert/pin failure. |
| `secnet_connection_shutdown_tls(conn, timeout_ms, cb, ud, &op)` | Sends/receives close_notify | Best-effort; completes on peer close. |
| `secnet_connection_tls_established(conn)` | 1 if TLS session active | |
| `secnet_connection_tls_peer_fingerprint(conn, out_hex, cap)` | Lowercase SHA-256 of peer cert | Needs 65-byte buffer. |

## Peers and sessions
| Function | Purpose | Notes |
|---|---|---|
| `secnet_peer_create(ctx, endpoint, &peer)` | Creates peer record | Disconnected initially. |
| `secnet_peer_destroy(peer)` | Frees peer | Rejected while a referencing session is ESTABLISHING/CLOSING. |
| `secnet_peer_get_info(peer, &info)` | Peer id/endpoint/state/auth/fingerprint | |
| `secnet_peer_set_connection(peer, conn)` | Attaches connection | Connection ownership stays with caller. |
| `secnet_peer_set_tls_context(peer, tls_ctx)` | Attaches TLS context for session establish | |
| `secnet_peer_get_connection(peer)` | Current connection or NULL | |
| `secnet_session_create(ctx, peer, &session)` | Creates session | `IDLE`. |
| `secnet_session_destroy(session)` | Frees session | Rejected while ESTABLISHING/CLOSING or referenced by transfers/file transfers. |
| `secnet_session_get_state(session)` | `IDLE`/`ESTABLISHING`/`ESTABLISHED`/`CLOSING`/`CLOSED` | Returned as status-compatible enum cast. |
| `secnet_session_establish(session, timeout_ms, cb, ud, &op)` | Runs TCP/TLS establishment if needed | Marks peer authenticated only with verified peer fingerprint. |
| `secnet_session_close(session, timeout_ms, cb, ud, &op)` | Graceful close | Transitions CLOSING -> CLOSED. |
| `secnet_session_get_peer(session)` | Back-pointer to peer | |

## Generic transfer engine
| Function | Purpose | Notes |
|---|---|---|
| `secnet_transfer_create(ctx, session, role, total_size, chunk_size, progress_cb, ud, &transfer)` | Creates ordered DATA/ACK transfer | `total_size` 64-bit; chunk bounded; progress callback per chunk. |
| `secnet_transfer_destroy(transfer)` | Frees transfer | Rejected from inside a callback. |
| `secnet_transfer_get_info(transfer, &info)` | State/transferred/chunk | |
| `secnet_transfer_send(transfer, data, len, timeout_ms, &sent)` | Sends next chunk(s) | Partial on timeout; cancel from callback honored. |
| `secnet_transfer_recv(transfer, buf, cap, timeout_ms, &got)` | Receives/validates ordered data | Duplicate/out-of-order handling per protocol. |
| `secnet_transfer_cancel(transfer)` | Cancels (terminal) | Idempotent-safe; callback not re-invoked. |
| `secnet_transfer_pause(transfer)` | Pauses transfer | In-flight call returns `AGAIN` when paused. |
| `secnet_transfer_resume(transfer)` | Resumes paused transfer | |

## File transfer (blocking)
| Function | Purpose | Notes |
|---|---|---|
| `secnet_file_config_init(cfg)` | Defaults (64 KiB chunk, 1 GiB max size) | |
| `secnet_file_create(ctx, session, cfg, &ft)` | Creates file transfer | Validates path/role/chunk/max_size/name; sender path is file, receiver path is directory. |
| `secnet_file_run(ft)` | Blocking META/RESUME/DATA/FIN/ERR transfer | SHA-256 verified; atomic no-overwrite publication; `.part` resume; returns final status. |
| `secnet_file_cancel(ft)` | Requests cancellation | Honored at next chunk/step; returns `CANCELLED` from run/poll. |
| `secnet_file_get_info(ft, &info)` | Name/role/transferred/total/completed/cancelled/sha256 | |
| `secnet_file_destroy(ft)` | Frees transfer and async state | Rejected from inside progress callback. |

## Async file transfer
| Function | Purpose | Notes |
|---|---|---|
| `secnet_file_start_async(ft)` | Allocates async state after `secnet_file_create` | Rejects double start/terminal/invalid descriptor. |
| `secnet_file_poll_async(ft, timeout_ms)` | One bounded step; returns OK on progress/timeout | Timeout leaves state unchanged; terminal error sets FAILED/CANCELLED. |
| `secnet_file_pause_async(ft)` | Pauses from any non-terminal state | Idempotent; `INVALID_STATE` when terminal. |
| `secnet_file_resume_async(ft)` | Restores exact saved state | `NEGOTIATING`/`ACTIVE`/`VERIFYING`. |
| `secnet_file_async_state_of(ft)` | `CREATED`/`NEGOTIATING`/`ACTIVE`/`PAUSED`/`VERIFYING`/`COMPLETED`/`CANCELLED`/`FAILED` | See lifecycle in `docs/API_SPECIFICATION.md`. |

## Discovery
| Function | Purpose | Notes |
|---|---|---|
| `secnet_discovery_config_init(cfg)` | Defaults (port 47820, 1000 ms, 5000 ms TTL) | |
| `secnet_discovery_start(ctx, cfg, cb, ud, &discovery)` | Starts IPv4 broadcast + IPv6 `ff02::1` discovery | Requires non-empty peer_id; callbacks on new/updated peers. |
| `secnet_discovery_poll(discovery, timeout_ms)` | Announce-if-due + process at most one datagram | Bounded by timeout; malformed datagrams ignored. |
| `secnet_discovery_announce(discovery)` | Sends an announcement immediately | |
| `secnet_discovery_get_peers(discovery, out, cap, &count)` | Copies live non-expired peers | Filters TTL without mutating. |
| `secnet_discovery_stop(discovery)` | Closes sockets and frees handle | |

## NAT traversal primitive: STUN Binding (additive, 1.1.8)
| Function | Purpose | Notes |
|---|---|---|
| `secnet_stun_binding(server, timeout_ms, &result)` | One RFC 5389 STUN Binding transaction over UDP (IPv4 or IPv6 server literal) | Returns server-reflexive `mapped_addr`/`mapped_port` and RFC 5389 `xor_mapped_addr`/`xor_mapped_port` plus optional `other_addr` (RFC 5780-style attribute if present). Transaction ID from OS CSPRNG (`/dev/urandom` / `BCryptGenRandom`). Retransmits with exponential backoff (500 ms..4 s) until `timeout_ms` (default 3000). Validates source address/port (RFC 5389 7.3.1), magic cookie, transaction ID, message type and attribute bounds; ignores foreign/spoofed responses. Error response -> `SECNET_ERR_AUTH`; truncated/invalid -> `SECNET_ERR_IO`; no reply -> `SECNET_ERR_TIMEOUT`. `result.struct_size` and `abi_version` must be set (`sizeof`, `SECNET_ABI_VERSION`). `server->host` must be an IPv4 dotted or IPv6 literal (IPv6 zone suffix allowed); hostnames return `SECNET_ERR_INVALID_ARGUMENT` (no DNS resolution). No ICE/TURN; no authentication attributes; no long-term credentials. |

## Relay
| Function | Purpose | Notes |
|---|---|---|
| `secnet_relay_config_init(cfg)` | Defaults | |
| `secnet_relay_start(ctx, cfg, &relay)` | Starts opaque byte relay with pair cap | `auth_secret` enables `SNRA` HMAC-SHA256 room auth. |
| `secnet_relay_poll(relay, timeout_ms)` | Accepts, parses handshakes, forwards bytes with backpressure | Bounded per-half buffers (64 KiB). |
| `secnet_relay_stop(relay)` | Stops relay and closes halves | |
| `secnet_connection_connect_relay(ctx, endpoint, room, timeout_ms, &conn)` | Connects to relay room (legacy `SNRL`) | Unauthenticated; prefer `_auth` when relay has a secret. |
| `secnet_connection_connect_relay_auth(ctx, endpoint, room, auth_secret, timeout_ms, &conn)` | Connects with HMAC-SHA256 `SNRA` handshake | Secret max 64 bytes; fails `AUTH` on rejection. |
