# API Specification (0.1.0)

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
- `void secnet_destroy(secnet_context_t *)` — frees context; NULL is a no-op. Caller should stop first.
- `secnet_status_t secnet_start(secnet_context_t *)` — transitions STOPPED -> RUNNING, emits STARTED. INVALID_STATE if already running.
- `secnet_status_t secnet_stop(secnet_context_t *)` — transitions RUNNING -> STOPPED, emits STOPPED. INVALID_STATE if not running.
- `secnet_state_t secnet_get_state(const secnet_context_t *)` — returns current state; invalid handle returns STOPPED.
- `secnet_status_t secnet_set_event_callback(secnet_context_t *, secnet_event_cb, void *)` — installs callback; NULL callback disables events.

## Specified modules
Transport, connection, async runtime, TLS 1.3 (including optional mTLS + fingerprint pinning), peer/session, transfer, file transfer, discovery, and relay APIs are declared in `include/secnet/secnet.h`. See `examples/README.md` for usage and `docs/THREADING.md` for the concurrency contract.

## TLS 1.3 transport (0.1.0, OpenSSL 3.x backend)
- `secnet_tls_config_init(secnet_tls_config_t *)` — defaults (handshake 10000 ms, shutdown 5000 ms). No-op on NULL.
- `secnet_tls_context_create(const secnet_tls_config_t *, secnet_tls_context_t **)` — validates struct/ABI/mode; client requires trust store (explicit `ca_file`/`ca_path` or system default paths, never trust-all); server requires `cert_file` + `key_file` and verifies key match (returns `SECNET_ERR_AUTH` on load/key mismatch). Forces TLS 1.3 min and max. `SECNET_ERR_NOT_FOUND` if CA file cannot be loaded.
- `secnet_tls_context_destroy(secnet_tls_context_t *)` — frees context; NULL safe. Caller must close connections using it first.
- `secnet_connection_start_tls(conn, tls_ctx, server_name, timeout_ms, callback, user_data, out_op)` — attaches TLS to an `SECNET_CONN_OPEN` connection with no pending operation; queues a handshake operation. `server_name` defaults to the connect endpoint host when NULL (client). DNS names set SNI + `SSL_set1_host`; IP literals use `X509_VERIFY_PARAM_set1_ip_asc` (no SNI). Handshake is non-blocking and advances only via `secnet_context_poll`. Timeout moves connection to `SECNET_CONN_FAILED` and delivers `SECNET_ERR_TIMEOUT`; callback-ter kernel maps verification/protocol failures to `SECNET_ERR_AUTH`/`SECNET_ERR_IO`.
- `secnet_connection_shutdown_tls(conn, timeout_ms, callback, user_data, out_op)` — queues `SSL_shutdown` progression. Completes `SECNET_OK` after `close_notify` exchange or peer closure; timeout leaves connection state unchanged and delivers `SECNET_ERR_TIMEOUT`.
- `secnet_connection_tls_established(const secnet_connection_t *)` — returns 1 after successful handshake, 0 otherwise/NULL.
- Once TLS is attached, `secnet_connection_send/recv`, `send_frame/recv_frame` and async send use the TLS layer. `send_async` copies the caller buffer before returning; callers may free it immediately.
- Timeout behavior: handshake/read/write timeouts on TLS connections mark the connection `SECNET_CONN_FAILED` (except TLS shutdown, which preserves state); non-TLS async semantics unchanged (timeout completes the operation with `SECNET_ERR_TIMEOUT`).
- Build: `SECNET_WITH_TLS=ON` (default) requires OpenSSL >= 3.0 (`find_package(OpenSSL 3.0 REQUIRED COMPONENTS SSL Crypto)`). With `OFF` TLS calls return `SECNET_ERR_UNSUPPORTED`.
- Not implemented: mutual TLS (client certificates), custom trust callbacks, session resumption APIs, per-cipher policy selection.
