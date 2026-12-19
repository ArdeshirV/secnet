# Architecture

## Current (0.1.0)
- `include/secnet/secnet.h` — public C ABI.
- `src/internal/secnet_internal.h` — private context layout and internal helpers.
- `src/core/error.c` — version and status text.
- `src/core/context.c` — config validation, context lifecycle, event dispatch.

Opaque `secnet_context_t` is defined only in internal headers. Public headers expose no implementation structures.

## Planned modules (not yet present)
`transport/` (TCP, TLS 1.3, future QUIC/WebSocket), `discovery/`, `connection/`, `session/`, `transfer/`, `security/`, `relay/`, `platform/`. Modules will be added only with implemented, tested code.

## Dependency policy
No external dependencies are introduced by the current foundation. Future TLS work will use a mature library (OpenSSL or a system crypto provider) rather than custom cryptography. `libsecnet` must not depend on `libbenc` or Securitor.
