# STUN / ICE / TURN Status (D-002 + vertical slice)

## Implemented vertical slice: STUN Binding client (RFC 5389)
`secnet_stun_binding()` in `src/core/stun.c` performs a single Binding
request/response to a STUN server IP literal (IPv4 or IPv6) over UDP and
returns the server-reflexive address (`MAPPED-ADDRESS` and
`XOR-MAPPED-ADDRESS`, plus `OTHER-ADDRESS` if present).

- `server.host` must be an IPv4/IPv6 literal (zone suffix allowed); hostnames are rejected with `INVALID_ARGUMENT` rather than silently timing out.
- 20-byte header, magic cookie `0x2112A442`, random 96-bit transaction ID from
  the OS CSPRNG (`/dev/urandom` or Windows `BCryptGenRandom`).
- Response validation: source IP address and source port must match the queried
  server (RFC 5389 section 7.3.1; IPv6 `%zone` suffixes stripped for comparison);
  message type, cookie, transaction ID match, 4-byte attribute padding, bounds
  checks; spoofed/foreign responses ignored.
- Bounded retransmission (500 ms doubling up to 4 s) until `timeout_ms`.
- Attribute decoding for IPv4 (family 1) and IPv6 (family 2), XOR decoding for
  XOR-MAPPED-ADDRESS per RFC 5389 section 15.2.
- No authentication attributes, no long-term credentials, no TURN.

Tests: `tests/unit/test_stun.c` (fake server: normal IPv4 MAPPED/XOR-MAPPED
round trip, error response -> `SECNET_ERR_AUTH`, truncated attribute length ->
`SECNET_ERR_IO`, wrong transaction ID ignored -> `SECNET_ERR_TIMEOUT`,
unreachable server -> timeout/IO, argument validation).

## Not implemented (deferred)
- NAT behavior discovery (RFC 5780 full set: CHANGE-REQUEST, MAPPING behavior,
  filtering/classification) — only `OTHER-ADDRESS` decoding exists.
- ICE (RFC 8445): candidate gathering, STUN connectivity checks over the
  app's sockets, offer/answer signaling, nomination, consent freshness.
- TURN (RFC 5766/8656): allocations, permissions, channels, authentication.
- Integration of STUN with discovery/session APIs (no automatic candidate
  gathering; caller uses `secnet_stun_binding` and supplies endpoints).

## Architectural decision (D-002)
Libsecnet's core remains LAN discovery + direct TCP/TLS 1.3 + opaque room
relay with end-to-end TLS. STUN/ICE/TURN is a large protocol family requiring
server infrastructure, credentials, signaling and NAT maintenance; it stays
out of the core v1.x API except for the standalone STUN binding primitive
above. Any future ICE/TURN subsystem must be optional, use maintained external
libraries where appropriate, not alter the existing ABI/protocol, and be
validated end-to-end before claiming NAT traversal support.
