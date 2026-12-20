# Threading and Callback Contract

libsecnet 0.2.26 is single-threaded per `secnet_context_t`.

- A Context and all handles created from it (connections, listeners, peers,
  sessions, transfers, file transfers, discovery, relays) must be used from one
  thread at a time. No internal locking is performed.
- Callbacks (`secnet_io_cb`, `secnet_event_cb`, `secnet_transfer_progress_cb`,
  `secnet_file_progress_cb`, `secnet_discovery_cb`) run synchronously on the
  thread that called the API or `secnet_context_poll()`.
- Handle lifetimes: a handle is invalid after its destroy/close function
  returns. `secnet_connection_close` invalidates the connection before
  invoking callbacks, so reentrant close in a callback is a safe no-op.
- Operation handles: a `secnet_operation_t *` returned by `*_async` /
  `*_start_tls` / `*_shutdown_tls` is valid while queued and during its callback
  invocation. Calling `secnet_operation_cancel` from inside the callback is
  safe (the operation is already terminal; the call is a no-op). Once the
  callback returns, the operation is freed by the library and the pointer must
  not be used again. Calling cancel on a stale pointer is a caller error.
- File-transfer callback reentrancy: `secnet_file_destroy` from inside a file progress callback returns `SECNET_ERR_INVALID_STATE`; `secnet_file_cancel` from a callback is honoured between chunks (transfer ends with `SECNET_ERR_CANCELLED` and `.part` cleanup as normal).
- Reentrancy: callbacks may call `secnet_operation_cancel` (on the operation
  that fired, or other live operations), close the connection, cancel/pause
  transfers, or create/destroy unrelated handles; they must not assume
  recursive `secnet_context_poll` or destroy the transfer descriptor that
  invoked them (destroy returns `SECNET_ERR_INVALID_STATE` during its callback).
- Synchronous send/recv/transfer/file APIs block the calling thread until
  completion or timeout. The transfer engine waits for a per-chunk ACK, so
  sender and receiver must run concurrently (typically separate processes in
  tests, or one Context per thread in an application).
- Cross-thread signalling is the caller's responsibility; pass data through
  application synchronization and call library functions only on the owning
  thread.
- Tests fork separate processes instead of using threads; TSan/thread-safety
  is NOT VERIFIED.
