# Decisions

## D-001 — NAT traversal / relay boundary (Stage 6, 2026-12-19)
- Assessment: libsecnet currently provides direct TCP + TLS 1.3 with optional LAN discovery. NAT hole-punching (STUN/ICE) and TURN require UAC/NA committee protocol stacks and external server infrastructure; implementing them from scratch is out of scope and violates "do not invent replacements for mature protocols".
- Decision: provide a minimal, application-level pairing relay boundary (`secnet_relay_*`) that forwards opaque encrypted bytes between two peers that join the same room. TLS remains end-to-end: each peer performs its normal TLS 1.3 handshake through the relayed connection, so the relay never sees plaintext and does not hold keys.
- Deferred: full STUN/ICE/TURN integration will require an external dependency (e.g., libnice/pjnath or an application-provided TURN client); documented as deferred. Relay pairing protocol currently uses a fixed header `SNRL` + length + room id and unauthenticated room matching; deployments SHOULD run the relay on a trusted network or add a shared room secret at the application layer.
- API: `secnet_relay_start/poll/stop`, `secnet_relay_config_t`, `secnet_connection_connect_relay` (connects to relay and sends room handshake).
- Limits: relay buffers 64 KiB per half, max pairs 16, no authentication, no keepalive; direct TCP connections are unaffected.
