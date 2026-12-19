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

## Not yet specified
Transport, discovery, connection, session, transfer, cancellation, and timeout APIs will be specified with their implementations.
