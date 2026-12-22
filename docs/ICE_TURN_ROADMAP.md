# ICE / TURN Architecture Roadmap

Status: STUN Binding primitive implemented (RFC 5389 client,
`secnet_stun_binding`). ICE and TURN are deferred (D-002); this is the design
analysis for future work, not an implementation claim.

## Current capabilities and gaps
| Capability | Status |
|---|---|
| STUN Binding over UDP (IPv4/IPv6 server literal, MAPPED/XOR-MAPPED/OTHER) | Implemented, tested |
| STUN over the same socket used for connectivity checks | Not implemented (binding opens its own ephemeral UDP socket) |
| ICE candidate model / gathering / signaling | Not implemented |
| Connectivity checks (STUN Binding request/response with USE-CANDIDATE, PRIORITY, ICE-CONTROLLED/CONTROLLING) | Not implemented |
| TURN allocation/permissions/channels/refresh/auth | Not implemented |
| Relay fallback | Opaque TCP room relay with end-to-end TLS exists (`secnet_relay_*`) |

## Design constraints
- Preserve ABI 2 and the existing 77+1 public API; new traversal APIs must be
  additive (e.g. `secnet_ice_*` / `secnet_turn_*`) and optional.
- Keep the core discovery/TCP/TLS/relay paths unchanged.
- STUN message codec should be factored into an internal reusable module
  (`stun_encode_attr`, `stun_parse_message`) that the Binding client and future
  ICE candidates share; current `stun.c` has static helpers only.
- Credentials/signaling remain application-provided (no infrastructure baked
  into the library).
- No new heavy dependencies unless justified; if a maintained library
  (e.g. libnice/pjnath) is adopted it must be optional and pinned.

## Staged plan (each independently testable)
1. **STUN codec extraction + connectivity-check primitives**
   - Refactor STUN encode/decode into reusable internal functions.
   - Add Binding request/response with PRIORITY, ICE-CONTROLLED /
     ICE-CONTROLLING, USE-CANDIDATE attributes; expose a low-level
     `secnet_stun_check()` over a caller-provided UDP socket (unit-testable
     against a fake server, no signaling).
2. **Candidate representation + gathering API (additive)**
   - `secnet_ice_candidate_t` (type host/srflx/relay, transport, address,
     port, priority, foundation, component).
   - Host candidates from local interfaces; srflx candidates via existing
     `secnet_stun_binding`; relay candidates from a TURN session (stage 5).
   - Caller-driven UDP socket opening (so permissions/multicast scope are
     explicit); bounded candidate count.
3. **ICE-lite agent / connectivity checks**
   - Pair formation and priority ordering, check scheduling with timeouts,
     nomination (controlling side), consent freshness.
   - Signaling is callback/application-provided: collect candidates -> send
     via app channel -> add remote candidates -> run checks -> selected pair
     callback. No hard-coded signaling protocol.
4. **Integration with sessions**
   - Optional `secnet_session_establish_ice()` path that hands a selected
     UDP/TCP transport to the existing TLS/session layer; keep existing TCP
     path unchanged. TLS 1.3 remains the security layer (ICE does not add
     authentication).
5. **TURN client (RFC 5766/8656)**
   - Allocate / refresh / CreatePermission / ChannelBind over authenticated
     UDP/TCP; long-term credential mechanism (MD5 key per RFC, or RFC 8489
     SHA-256 when available); allocation expiry threading; relay data via
     channels/send indications; mapping into `secnet_ice_candidate_t` relay
     candidates.
6. **Fallback policy + limits**
   - Bounded checks, allocation lifetime, per-peer limits; fall back to
     existing room relay/end-to-end TLS when ICE fails; document failure
     modes.

## Test strategy per stage
- Fake UDP servers for STUN/TURN message exchange (no network dependency).
- Deterministic packet-drop/reorder/duplicate injection.
- Multi-container validation like `docs/CROSS_NETWORK_VALIDATION.md`.
- Explicit note that NAT traversal is not claimed until end-to-end tests with
  real NAT topologies pass.

## Non-goals for 1.x
- No bundled TURN server, no automatic credential provisioning, no
  signaling protocol implementation, no change to ABI 2.
