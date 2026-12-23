# API Specification (1.1.8)

## Conventions
- Prefix `secnet_`; types `secnet_*_t`; macros `SECNET_*`.
- Functions return `secnet_status_t`. `SECNET_OK` is 0.
- Strings returned are static, valid for library lifetime, never freed by caller.
- `secnet_config_t` must be initialized with `secnet_config_init`; `struct_size` and `abi_version` are validated.
- Opaque `secnet_context_t`; memory owned by the library and released by `secnet_destroy`.
- Callbacks: invoked synchronously in the caller's thread for the current foundation; must not call `secnet_destroy` on the same context. Thread-safety: contexts are not thread-safe for concurrent access yet.
- ABI: major version increments on incompatible ABI change; `secnet_abi_version()` exposes the ABI version.

## Functions
- `const char *secnet_version(void)` — semantic version string.
- `uint32_t secnet_abi_version(void)` — ABI version.
- `const char *secnet_status_string(secnet_status_t)` — static description; unknown codes return "unknown error".
- `void secnet_config_init(secnet_config_t *)` — fills defaults; NULL is a no-op.
- `secnet_status_t secnet_create(const secnet_config_t *, secnet_context_t **)` — validates config (non-NULL, matching struct_size/abi, non-zero max_connections and max_message_size), allocates context.
- `void secnet_destroy(secnet_context_t *)` — frees context; NULL is a no-op. Tears down all still-registered relays, discoveries, file transfers, transfers, connections, sessions, peers and listeners in that order, completing pending operation callbacks with `SECNET_ERR_INVALID_STATE`; safe to call in any state (RUNNING or STOPPED).
- `secnet_status_t secnet_start(secnet_context_t *)` — transitions STOPPED -> RUNNING, emits STARTED. INVALID_STATE if already running.
- `secnet_status_t secnet_stop(secnet_context_t *)` — transitions RUNNING -> STOPPED, emits STOPPED. INVALID_STATE if not running. Does not close existing connections or cancel pending operations; release them explicitly or via `secnet_destroy`.
- `secnet_state_t secnet_get_state(const secnet_context_t *)` — returns current state; invalid handle returns STOPPED.
- `secnet_status_t secnet_set_event_callback(secnet_context_t *, secnet_event_cb, void *)` — installs callback; NULL callback disables events.
- `secnet_status_t secnet_context_poll(secnet_context_t *, uint32_t timeout_ms)` — drives pending async operations (TLS handshake/shutdown, async sends) on connections registered in the context, waiting up to `timeout_ms` for socket readiness. Operates on registered connections regardless of context STOPPED/RUNNING state (stop does not cancel operations). Cooperative, single-threaded: call from the context owner thread; callbacks run synchronously inside poll.

## Specified modules
Transport, connection, async runtime, TLS 1.3 (including optional mTLS + fingerprint pinning), peer/session, transfer, file transfer, discovery, and relay APIs are declared in `include/secnet/secnet.h`. See `examples/README.md` for usage and `docs/THREADING.md` for the concurrency contract.

## TLS 1.3 transport (1.1.8, OpenSSL 3.x backend)
- `secnet_tls_config_init(secnet_tls_config_t *)` — defaults (handshake 10000 ms, shutdown 5000 ms). No-op on NULL.
- `secnet_tls_context_create(const secnet_tls_config_t *, secnet_tls_context_t **)` — validates struct/ABI/mode; client requires trust store (explicit `ca_file`/`ca_path` or system default paths, never trust-all); server requires `cert_file` + `key_file` and verifies key match (returns `SECNET_ERR_AUTH` on load/key mismatch). Forces TLS 1.3 min and max. `SECNET_ERR_NOT_FOUND` if CA file cannot be loaded.
- `secnet_tls_context_destroy(secnet_tls_context_t *)` — frees context; NULL safe. Caller must close connections using it first.
- `secnet_connection_start_tls(conn, tls_ctx, server_name, timeout_ms, callback, user_data, out_op)` — attaches TLS to an `SECNET_CONN_OPEN` connection with no pending operation; queues a handshake operation. `server_name` defaults to the connect endpoint host when NULL (client). DNS names set SNI + `SSL_set1_host`; IP literals use `X509_VERIFY_PARAM_set1_ip_asc` (no SNI). Handshake is non-blocking and advances only via `secnet_context_poll`. Timeout moves connection to `SECNET_CONN_FAILED` and delivers `SECNET_ERR_TIMEOUT`; callback-ter kernel maps verification/protocol failures to `SECNET_ERR_AUTH`/`SECNET_ERR_IO`.
- `secnet_connection_shutdown_tls(conn, timeout_ms, callback, user_data, out_op)` — queues `SSL_shutdown` progression. Completes `SECNET_OK` after `close_notify` exchange or peer closure; timeout leaves connection state unchanged and delivers `SECNET_ERR_TIMEOUT`.
- `secnet_connection_tls_established(const secnet_connection_t *)` — returns 1 after successful handshake, 0 otherwise/NULL.
- Once TLS is attached, `secnet_connection_send/recv`, `send_frame/recv_frame` and async send use the TLS layer. `send_async` copies the caller buffer before returning; callers may free it immediately.
- Timeout behavior: handshake/read/write timeouts on TLS connections mark the connection `SECNET_CONN_FAILED` (except TLS shutdown, which preserves state); non-TLS async semantics unchanged (timeout completes the operation with `SECNET_ERR_TIMEOUT`).
- Build: `SECNET_WITH_TLS=ON` (default) requires OpenSSL >= 3.0 (`find_package(OpenSSL 3.0 REQUIRED COMPONENTS SSL Crypto)`). With `OFF` TLS calls return `SECNET_ERR_UNSUPPORTED`.
- Mutual TLS is optional: client mode may pass `cert_file`+`key_file` (presented as client certificate); server `require_client_cert=1` requires `ca_file`/`ca_path` and sets `SSL_VERIFY_PEER|SSL_VERIFY_FAIL_IF_NO_PEER_CERT`. `pinned_fingerprint` (64-char lowercase SHA-256 hex of peer leaf certificate) enforces pinning; mismatch -> `SECNET_ERR_AUTH`. `secnet_connection_tls_peer_fingerprint` extracts the peer certificate SHA-256.
- Not implemented: custom trust callbacks, session resumption APIs, per-cipher policy selection.


## Frame error handling (1.1.8)
- `secnet_connection_recv_frame` marks the connection `SECNET_CONN_FAILED` on any unrecoverable framing error: invalid frame version/header, declared payload above `max_message_size` or caller `cap`, timeout after a partial header/payload, or socket error after bytes were read. This fails closed so desynchronised framing cannot silently corrupt subsequent message boundaries.
- A timeout with zero header bytes read leaves the connection `SECNET_CONN_OPEN` (receive retry remains valid).
- `secnet_connection_recv`/`send` reject connections that are not OPEN with `SECNET_ERR_INVALID_STATE`.

- Session concurrency: a session permits one active generic transfer or file transfer at a time; creating another while one is active returns `SECNET_ERR_INVALID_STATE` (frames are not multiplexed on one session).

## Messaging (1.1.8)
- `secnet_connection_send_message(conn, data, len, timeout_ms)` sends one frame with flag `SECNET_MESSAGE_FLAG` (0x10) over TCP or TLS.
- `secnet_connection_recv_message(conn, buf, cap, timeout_ms, out_len)` receives one frame, requires flag 0x10, returns payload length; other flags return `SECNET_ERR_INVALID_STATE`.
- Messages are reliable and ordered per connection while the connection stays open (TCP/TLS guarantees); no persistence or application-level delivery acknowledgement.

## Transfer engine (1.1.8)
Frames over `secnet_connection_send_frame`/`recv_frame`:
- DATA flag `0x01`: payload `[seq:u32be][data]`; ACK flag `0x02`: payload `[seq:u32be]`.
- `secnet_transfer_create` requires an ESTABLISHED session; roles SENDER/RECEIVER;
  `chunk_size` 1..1 MiB; `total_size` 1..64 GiB.
- `secnet_transfer_send` sends one chunk and waits for the matching ACK (receiver
  must run concurrently, e.g. separate process/thread with its own Context).
- `secnet_transfer_recv` validates sequence, ACKs, and on duplicate (seq < next)
  re-ACKs and returns `SECNET_ERR_AGAIN`; out-of-order fails the transfer.
- Pause/resume: paused transfers reject send/recv with `SECNET_ERR_INVALID_STATE`;
  pause is idempotent; resume requires paused state.
- Progress callback is invoked on state change and after each chunk.
- `secnet_transfer_destroy` accepts any state (force cleanup; safe in context teardown).

## File transfer (1.1.8)
- Config: `role`, `path` (sender = source file path; receiver = existing destination
  directory), `max_size` (default 1 GiB), `chunk_size` (default 64 KiB, max 1 MiB),
  `timeout_ms`, optional progress callback.
- Protocol frames: META `0x03` `[name_len:u16][total:u64][name]`,
  RESUME `0x04` `[offset:u64]`, DATA `0x05` `[offset:u64][bytes]`,
  FIN `0x06` `[total:u64]`, ERR `0x07` `[code:u32]`.
- Receiver requires an existing directory, validates filename (no `/`, `\`,
  control chars, `.` or `..`), refuses to overwrite an existing destination
  (`SECNET_ERR_EXISTS`), writes `<dest>.part` and atomically renames on success,
  resumes from an existing `.part` whose size <= total.
- `secnet_file_run` is blocking and may be called once; it rejects completed, failed, or cancelled descriptors with `SECNET_ERR_INVALID_STATE`, and marks the descriptor failed when the session/connection is unavailable. `secnet_file_cancel` is checked between chunks, rejects completed/failed descriptors with `SECNET_ERR_INVALID_STATE`, and is idempotent once cancelled; create a new descriptor to retry.
- Integrity: sender sends complete-file SHA-256 in FIN (40-byte payload);
  receiver hashes written content (resume-aware) and rejects mismatch with
  `SECNET_ERR_INTEGRITY`. Optional `expected_sha256` pin in config. Result hash
  exposed in `secnet_file_info_t.sha256`. A hash is not sender authentication.
- Relay rooms: `secnet_relay_config_t.auth_secret` enables `"SNRA"` handshake
  with HMAC-SHA256 tag; clients use `secnet_connection_connect_relay_auth`.
  Legacy unauthenticated pairing allowed only when no secret is configured.

## Discovery (1.1.8)
- IPv4 UDP broadcast announcement `SNPD` + version(1) + flags(1) + service_port(u16) +
  name_len(1) + peer_id; configurable `discovery_port`, `service_port`, `peer_id`,
  `announce_interval_ms`, `peer_ttl_ms`, `enable_broadcast`.
- IPv6: when a UDP6 socket can bind the same `discovery_port` (`IPV6_V6ONLY`), the
  same SNPD announcement is sent to `::1` and link-local all-nodes multicast
  `ff02::1`. The multicast group is joined on the selected UP, multicast-capable,
  non-loopback IPv6 interface when present (falling back to loopback). Received
  link-local source addresses retain their zone identifier (`fe80::...%ifname`
  or `%scopeid`) in `endpoint.host`.
- Polling `secnet_discovery_poll(timeout_ms)` waits on IPv4+IPv6 sockets via
  `secnet_sock_wait_any`, processes at most one datagram, validates all fields
  (magic, version, flags, length, non-empty name, no NUL, non-zero service port),
  ignores self, dedupes/updates by `peer_id`, expires stale peers (TTL), supports
  up to 64 peers, and invokes the callback with `is_new`.
- `timeout_ms == 0` is non-blocking (a ready datagram is still processed); a
  positive timeout is clamped to the next announcement time. `enable_broadcast`
  disables outgoing announcements; `get_peers` filters expired entries without
  mutating state.
- Repeated start/stop cycles are supported (socket cleanup on stop/destroy);
  malformed IPv4 and IPv6 datagrams are ignored without affecting known peers.
- Interface selection uses platform interface indices
  (`if_nametoindex`/`if_indextoname` on POSIX; Windows interface index in
  `socket_windows.c`), not interface names as portable identifiers.
- Discovery is NOT authentication. Discovered endpoints must go through normal
  connect + TLS session establishment.

## Relay (1.1.8)
- `secnet_relay_start` listens on `bind_host:port`, accepts up to `max_pairs*2`
  connections; clients call `secnet_connection_connect_relay(..., room, ...)` which
  sends `SNRL` + room_len(1) + room (room length 1..32).
- Two halves with the same room are paired; bytes are forwarded opaquely in both
  directions with 64 KiB buffers. TLS remains end-to-end.
- Authenticated room pairing: when `auth_secret` is set, relay requires `SNRA` + HMAC-SHA256 tag; legacy `SNRL` clients and wrong tags are closed. Without a secret, legacy `SNRL` pairing remains unauthenticated (trusted-network boundary).

## Poll contracts (1.1.8)
All public poll functions are cooperative, run on the context-owner thread, and
never call back on another thread. `timeout_ms` is `uint32_t` (no negative values).
- `secnet_context_poll(ctx, timeout_ms)`: performs one pass of pending async work
  (`poll_progress`); if progress is made it returns `SECNET_OK` immediately.
  Otherwise it waits up to `timeout_ms` for readiness of connections with pending
  operations and returns `SECNET_OK` when the deadline elapses or work is ready.
  `timeout_ms == 0` returns immediately (non-blocking). Does not block longer than
  the deadline even while operations progress.
- `secnet_relay_poll(relay, timeout_ms)`: accept/read/forward pass; with
  `timeout_ms == 0` performs exactly one non-blocking pass and returns. With a
  positive timeout it keeps working until the deadline, returning at or before it
  even while traffic continues. Unpaired halves expire after 30 s.
- `secnet_discovery_poll(d, timeout_ms)`: sends one announcement if due, receives
  and validates at most one datagram (callback on new peer), expires stale peers.
  `timeout_ms == 0` is non-blocking (a ready datagram is still processed).
  A positive timeout waits up to `timeout_ms`, clamped to the next scheduled
  announcement so periodic announces stay on schedule; returns `SECNET_OK` on
  timeout or after one datagram.
- `secnet_sock_wait_any`/`poll` internals clamp timeout values above `INT_MAX`
  milliseconds to avoid overflow in the platform call.

## Operation lifetime (1.1.8)
- `secnet_operation_t *` is valid from submission until its callback returns (or the connection is closed). The library invokes the callback while the operation is still valid and frees it afterwards; cancel called from inside the callback is a safe no-op.
- After the callback returns the handle is invalid. Cancel on a queued operation before polling removes it and invokes its callback with `SECNET_ERR_CANCELLED`.

## Async file transfer (1.1.8)
- `secnet_file_start_async(ft)` allocates async state (after `secnet_file_create`). Rejects a second start and terminal/invalid descriptors.
- `secnet_file_poll_async(ft, timeout_ms)` drives the state machine without blocking longer than `timeout_ms`; returns `SECNET_OK` when progress occurred or timeout elapsed (state unchanged on budget expiry), or a terminal error (`SECNET_ERR_*`, state FAILED/CANCELLED). Each poll performs one bounded step: at most one frame send/queue or one frame processing (sender hashing in CREATED is one step). Partial frame bytes stay buffered across timeouts and are resumed on the next poll; no partial frame is discarded.
- `secnet_file_async_state_of(ft)` returns CREATED / NEGOTIATING / ACTIVE / PAUSED / VERIFYING / COMPLETED / CANCELLED / FAILED.
- Legal transitions:
  - Sender: CREATED -> NEGOTIATING (hash + queue META) -> ACTIVE (RESUME received) -> VERIFYING (FIN queued) -> COMPLETED (FIN ACK received).
  - Receiver: CREATED -> NEGOTIATING -> ACTIVE (META validated, `.part` opened, RESUME queued) -> VERIFYING (FIN received) -> COMPLETED (digest matched, published, ACK flushed).
  - Any non-terminal state -> FAILED (protocol/IO/limit/integrity/timeout errors) or CANCELLED (cancel). PAUSED preserves the previous state and resumes back to it.
  - COMPLETED, FAILED and CANCELLED are terminal; `secnet_file_destroy` is allowed in every state.
- Terminal behavior: repeated `secnet_file_poll_async` after COMPLETED returns `SECNET_OK`; after FAILED/CANCELLED it returns `SECNET_ERR_INVALID_STATE`. Pause/resume on terminal states return `SECNET_ERR_INVALID_STATE`.
- Cancellation: `secnet_file_cancel(ft)` marks the descriptor; the next poll (or the current step before/after a chunk) transitions to CANCELLED and returns `SECNET_ERR_CANCELLED` without further I/O. A cancelled receiver leaves the valid `.part` (if any) for resume; a cancelled sender leaves the peer to fail/resume. Cancel in CREATED/NEGOTIATING is honoured before any META/DATA is sent.
- Pause/resume: pause is idempotent and transitions to PAUSED from any non-terminal state (including NEGOTIATING and VERIFYING). While paused, poll is a no-op returning `SECNET_OK` and no I/O occurs. Resume restores the saved state (NEGOTIATING/ACTIVE/VERIFYING) and re-emits progress.
- Ownership: the async state owns its socket (borrowed via the session/peer connection), source/destination `FILE*` handles, `.part` path, receive/send buffers and SHA-256 context. `secnet_file_destroy` frees them after closing the connection reference has been released; the connection and session are owned by the caller. Buffers are bounded by `chunk_size` plus one frame header.
- Callbacks: `progress_cb` fires synchronously on the polling thread on chunk progress and terminal transitions (including pause/resume). `secnet_file_destroy` from a callback returns `SECNET_ERR_INVALID_STATE`; `secnet_file_cancel` from a callback is honoured at the next chunk boundary.
- Failure handling:
  - META stage: close before/partial META -> FAILED (`SECNET_ERR_IO`), malformed/invalid META -> `SECNET_ERR_INVALID_ARGUMENT` + ERR, size over `max_size` -> `SECNET_ERR_LIMIT` + ERR, existing destination -> `SECNET_ERR_EXISTS` + ERR, `.part` symlink/invalid -> failure and no publication, stale `.part` larger than declared total -> `SECNET_ERR_INVALID_STATE` and the stale `.part` is removed. `.part` open fails -> ERR. No invalid metadata is used for any filesystem operation.
  - FIN stage: partial FIN / sender disconnect before FIN -> FAILED (`SECNET_ERR_IO`), `.part` retained for resume; malformed FIN or total mismatch -> `SECNET_ERR_INVALID_STATE`; SHA-256 or `expected_sha256` mismatch -> `SECNET_ERR_INTEGRITY`, `.part` removed, nothing published.
  - Publication: only after digest verification succeeds; POSIX uses `linkat(2)` (atomic no-overwrite) then unlinks `.part`; publish `EEXIST` is `SECNET_ERR_EXISTS` and never overwrites. Publication is performed once per receiver transfer (guarded against re-entry while VERIFYING).
  - Lost/failed final ACK: once the receiver has verified and published, a timed-out/failed or closed connection while flushing the final ACK does not undo the completed file; the receiver reports COMPLETED and the sender reports failure/timeout (and can resume from its side). Never reports COMPLETED before verification and publication succeed.
- Same wire protocol (META/RESUME/DATA/FIN/ERR), SHA-256 verification, `.part` resume, symlink-safe publication and overwrite protection as `secnet_file_run`. `secnet_file_destroy` frees async state.
- Destination validation and receiver setup occur on the first poll; `secnet_file_get_info` reflects live progress.

## Async transfer lifecycle (1.1.8)
```
CREATED -> NEGOTIATING -> ACTIVE -> VERIFYING -> COMPLETED
   |            |            |           |
   +------------+------------+-----------+--> FAILED / CANCELLED
   PAUSED (from any non-terminal state, restores saved state on resume)
```
- Result classification is observable via `secnet_file_async_state_of` and `secnet_file_get_info` (`completed`, `cancelled`, `sha256`, counters) plus the return status of the poll that failed.
- `secnet_file_run` (blocking) and the async path share the same protocol and publication helpers; the async path is recommended for UI/event-loop integration.

## File-transfer callback reentrancy (1.1.8)
- `secnet_file_destroy` invoked from a file progress callback returns `SECNET_ERR_INVALID_STATE` (destroy after the callback returns). `secnet_file_cancel` invoked from a file progress callback is honoured at the next chunk boundary.

## Callback reentrancy (1.1.8)
- `secnet_transfer_destroy` called from inside a progress callback returns `SECNET_ERR_INVALID_STATE` (the descriptor may be destroyed after the callback returns).
- `secnet_transfer_cancel` / `secnet_transfer_pause` called from inside a progress callback are honoured: the in-flight `send`/`recv` returns `SECNET_ERR_CANCELLED` (or `SECNET_ERR_AGAIN` for pause) without sending/receiving further and preserves the terminal/paused state. Cancel from inside a callback does not emit a recursive second notification.
- Callbacks run synchronously on the calling thread; single-threaded per Context contract unchanged.

## Fuzzing harnesses (1.1.8)
- `fuzz_bounded_tests` (CTest, all platforms): deterministic pseudo-random sweeps
  over frame decode/encode, filename validation, hex decoding, status strings.
- Optional libFuzzer targets (Clang): `tests/fuzz/fuzz_frame.c` and
  `tests/fuzz/fuzz_file_parse.c`, enabled with `-DSECNET_BUILD_FUZZ=ON`. Example:
  `cmake -S . -B build-fuzz -DCMAKE_C_COMPILER=clang -DSECNET_BUILD_FUZZ=ON -DSECNET_WITH_TLS=OFF -DSECNET_BUILD_TESTS=OFF && cmake --build build-fuzz && ./build-fuzz/secnet_fuzz_frame -max_total_time=60`.
  CI runs 60 s bounded fuzz sessions; longer campaigns are optional and not
  claimed as an independent audit.

## STUN Binding primitive (additive in 1.1.8)
- `secnet_stun_binding(&server, timeout_ms, &result)` performs one RFC 5389
  Binding transaction over UDP (`server.host` must be an IPv4/IPv6 literal) and fills `secnet_stun_result_t` with
  `MAPPED-ADDRESS` / `XOR-MAPPED-ADDRESS` (and `OTHER-ADDRESS` if present).
  See `docs/STUN_ICE_TURN.md`. ICE and TURN remain deferred (D-002).

## Lifecycle/callback notes
- Connection close transitions sessions whose peer used that connection from ESTABLISHED to CLOSED, detaches peers referencing it, and invalidates the handle before callbacks.
- Session establish marks peer authenticated only when a verified peer certificate
  fingerprint was captured; session close transitions CLOSING -> CLOSED.
- `secnet_peer_destroy` rejects while a referencing session is ESTABLISHING/CLOSING;
  `secnet_session_destroy` rejects while ESTABLISHING/CLOSING or referenced by
  transfers/file transfers.
- External consumer: `examples/consumer` uses only installed header and
  `find_package(secnet CONFIG REQUIRED)` + `secnet::secnet`.
