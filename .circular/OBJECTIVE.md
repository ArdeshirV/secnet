# Objective
Build `libsecnet`, an independent cross-platform secure networking library in C11 with a C ABI.
Repository: ArdeshirV/secnet. No dependency on libbenc or Securitor; no application-level content encryption.

## Scope
Core runtime, transport (TCP, TLS 1.3, future QUIC/WebSocket), LAN discovery, connection management, peer identity/authentication boundary, sessions, generic data transfer, streaming resumable file transfer, optional relay/NAT traversal, cross-platform support.

## Acceptance criteria
- Real implemented and tested capabilities for each milestone described in docs/ROADMAP.md.
- Builds cleanly with warnings-as-errors; tests run via CTest; evidence recorded.
- English and Persian documentation match implementation.
- Version stays 0.x until M10/M11 criteria verified.

## TLS decision
TLS 1.3 only (min=max=TLS1_3_VERSION) via OpenSSL 3.x, mandatory by default (SECNET_WITH_TLS=ON) with optional OFF build. Verification enabled by default; no insecure bypass mode. Mutual TLS deferred (documented limitation).
