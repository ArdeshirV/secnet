# Decisions

## D-001 — NAT traversal / relay boundary (Stage 6, 2026-12-19)
- Assessment: libsecnet currently provides direct TCP + TLS 1.3 with optional LAN discovery. NAT hole-punching (STUN/ICE) and TURN require UAC/NA committee protocol stacks and external server infrastructure; implementing them from scratch is out of scope and violates "do not invent replacements for mature protocols".
- Decision: provide a minimal, application-level pairing relay boundary (`secnet_relay_*`) that forwards opaque encrypted bytes between two peers that join the same room. TLS remains end-to-end: each peer performs its normal TLS 1.3 handshake through the relayed connection, so the relay never sees plaintext and does not hold keys.
- Deferred: full STUN/ICE/TURN integration will require an external dependency (e.g., libnice/pjnath or an application-provided TURN client); documented as deferred. Relay pairing moved from unauthenticated `SNRL` to optional authenticated `SNRA` (HMAC-SHA256 shared secret, `auth_secret`) in 0.2.0; legacy `SNRL` remains only when no secret is configured and is unauthenticated.
- API: `secnet_relay_start/poll/stop`, `secnet_relay_config_t`, `secnet_connection_connect_relay` (connects to relay and sends room handshake).
- Limits: relay buffers 64 KiB per half, max pairs 16, no authentication, no keepalive; direct TCP connections are unaffected.

## D-002 — STUN/ICE/TURN evaluation (post-v1.0.0, 2026-12-22)
- Question: does STUN/ICE/TURN belong in libsecnet's core responsibility for the post-v1.0.0 line?
- Evaluation:
  - LAN discovery (UDP broadcast + IPv6 ff02::1) and direct TCP + TLS 1.3 cover the library's stated core: same-LAN/known-address secure P2P, plus an opaque authenticated room relay (`SNRA`) for NATed peers with an application-provided relay server.
  - STUN (RFC 5389/8489) requires external server infrastructure and reflexive-address handling; ICE (RFC 8445) requires offer/answer, candidate prioritization, connectivity checks and an SDP-like signaling channel; TURN (RFC 5766/8656) requires an authenticated allocation/relay server. Each is a full protocol stack with its own security surface, keepalive and permission models, and mobile/background constraints (Android Wi-Fi multicast locks, iOS Local Network permission, cellular NAT rebinding).
  - Authentication, privacy and NAT-compatibility decisions (who authenticates TURN allocations, credential provisioning, traffic accounting) are application concerns that libsecnet cannot decide without imposing infrastructure.
  - Introducing an external dependency (libnice/pjnath or custom) conflicts with the project's dependency-light, no-custom-crypto policy and increases review/maintenance burden for a v1.x-patch release.
  - The existing relay + end-to-end TLS design already provides a working, reviewable NAT bypass path when a relay is reachable.
- Decision: keep STUN/ICE/TURN deferred in the post-v1.0.0 line (D-001 retained). If implemented later, it must be a clearly separated optional subsystem (e.g., a separate `secnet_traversal_*` module with explicit credentials, signaling hooks, per-candidate limits, keepalive bounds and documented trust boundaries) that does not change the core transport/discovery path or ABI 2.
- Non-goals: no change to existing LAN discovery, direct TCP/TLS, relay or file-transfer APIs; no protocol version bump.
