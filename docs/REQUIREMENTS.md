# Requirements

Status keys: IMPLEMENTED, PARTIAL, PLANNED. Evidence lives in `.circular/TESTS.md`.

## Functional
- R-CORE-1 Context creation, configuration, start/stop lifecycle — IMPLEMENTED
- R-CORE-2 Config validation of struct size, ABI, limits — IMPLEMENTED
- R-CORE-3 Event callback for lifecycle events — IMPLEMENTED (synchronous)
- R-CORE-4 Thread-safe operation, asynchronous event loop, cancellation, timeouts — PLANNED
- R-TCP-1 TCP transport with partial read/write and timeouts — PLANNED
- R-TLS-1 TLS 1.3 authenticated transport with certificate validation — PLANNED
- R-DISC-1 LAN peer discovery (UDP broadcast/multicast) — PLANNED
- R-CONN-1 Connection state machine and reconnection — PLANNED
- R-AUTH-1 Peer identity/authentication boundary — PLANNED
- R-SESS-1 Session lifecycle and replay-protection requirements — PLANNED
- R-XFER-1 Framed generic binary transfer with limits and cancellation — PLANNED
- R-FILE-1 Streaming chunked resumable file transfer with integrity checks — PLANNED
- R-RELAY-1 Optional relay/NAT traversal — PLANNED

## Non-functional
- C11, C ABI, opaque handles, CMake build, warnings-as-errors.
- No custom cryptography; no dependency on libbenc or Securitor.
- Cross-platform targets: Linux, Windows, macOS, Android, iOS (only Linux verified so far).
- LGPL-2.1 license compatibility for dependencies.
