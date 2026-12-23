# Requirements

Status keys: IMPLEMENTED, PARTIAL, DEFERRED, NOT VERIFIED. Evidence lives in `.circular/TESTS.md` and `docs/PLATFORM_SUPPORT.md`.

## Functional
- R-CORE-1 Context creation, configuration, start/stop lifecycle — IMPLEMENTED / VERIFIED
- R-CORE-2 Config validation of struct size, ABI, limits — IMPLEMENTED / VERIFIED
- R-CORE-3 Event callback for lifecycle events — IMPLEMENTED / VERIFIED (synchronous)
- R-CORE-4 Thread-safe operation, async event loop, cancellation, timeouts — PARTIAL: async poll/send/cancel/timeouts IMPLEMENTED; thread safety NOT VERIFIED (`docs/THREADING.md`)
- R-TCP-1 TCP transport with partial read/write and timeouts — IMPLEMENTED / VERIFIED: Linux, macOS and Windows native CI; MinGW/Wine
- R-TLS-1 TLS 1.3 authenticated transport with certificate validation — IMPLEMENTED / Linux loopback VERIFIED (optional mTLS + pinning)
- R-DISC-1 LAN peer discovery (UDP broadcast/multicast) — IMPLEMENTED / VERIFIED: IPv4 broadcast + IPv6 `ff02::1` multicast with interface selection, link-local `%zone`, TTL/dedupe (loopback, host Wi-Fi multicast, Docker netns); BSD/macOS same-host dual-instance limitation documented
- R-CONN-1 Connection state machine and reconnection — PARTIAL: state machine IMPLEMENTED; automatic reconnection not implemented
- R-AUTH-1 Peer identity/authentication boundary — IMPLEMENTED: verified certificate fingerprint bound to peer; application trust policy
- R-SESS-1 Session lifecycle and replay-protection requirements — IMPLEMENTED: lifecycle/establish/close; replay protection delegated to TLS 1.3
- R-XFER-1 Framed generic binary transfer with limits and cancellation — IMPLEMENTED / VERIFIED (pause/resume, duplicate re-ACK)
- R-FILE-1 Streaming chunked resumable file transfer with integrity checks — IMPLEMENTED / VERIFIED: SHA-256 (FIN digest + optional pin), async + blocking, `.part` resume, atomic no-overwrite publication (POSIX `linkat`, Windows handle-based rename)
- R-RELAY-1 Optional relay/NAT traversal — PARTIAL: opaque pairing relay IMPLEMENTED / VERIFIED (optional HMAC-SHA256 SNRA auth, constant-time tag); STUN Binding client IMPLEMENTED (RFC 5389, source/txid validation); ICE/TURN DEFERRED (D-002)

## Non-functional
- C11, C ABI, opaque handles, CMake build, warnings-as-errors — VERIFIED.
- No custom cryptography; no dependency on libbenc or Securitor — VERIFIED.
- Cross-platform targets: Linux x86_64 VERIFIED (31/31 + TLS-off 14/14); macOS native CI VERIFIED (31/31, TLS-off/pure-C); macOS x86_64/arm64 cross (MacOSX.sdk) BUILT; Windows native CI VERIFIED (12 portable tests, MSVC+vcpkg); MinGW cross + Wine VERIFIED; Linux aarch64/Android arm64 cross BUILT (runtime NOT TESTED); iOS BLOCKED (no SDK); physical two-device LAN NOT PERFORMED.
- LGPL-2.1 license compatibility for dependencies — OpenSSL is Apache-2.0; project license LGPL-2.1.
