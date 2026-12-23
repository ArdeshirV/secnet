# Architecture

## Current (1.1.7)
- `include/secnet/secnet.h` — public C ABI, opaque handles only.
- `src/internal/secnet_internal.h` — private structs for context, connection, listener, peer, session, transfer, file transfer, discovery, relay and lists.
- `src/internal/secnet_frame.h`, `secnet_frame_internal.h` — frame header constants; `secnet_socket.h` — platform socket abstraction; `secnet_tls_internal.h` — TLS internal API.
- `src/core/error.c` — version, ABI, status strings.
- `src/core/context.c` — config validation, lifecycle, event dispatch, ordered teardown (relays → discoveries → file transfers → transfers → connections → sessions → peers → listeners).
- `src/core/time.c` — monotonic millisecond clock (POSIX `clock_gettime`, Windows `GetTickCount64`).
- `src/core/peer.c` — Peer and Session lifecycle, registries, establish/close callbacks, peer authentication state binding; transfer/file registries.
- `src/core/transfer.c` — generic transfer engine over existing framing: DATA (0x01) / ACK (0x02), chunking, progress, pause/resume, duplicate re-ACK.
- `src/core/file.c` — file transfer protocol: META (0x03) / RESUME (0x04) / DATA (0x05) / FIN (0x06) / ERR (0x07); safe filenames, `.part` temp + atomic rename, no overwrite.
- `src/core/discovery.c` — IPv4 UDP broadcast discovery, SNPD announcements, TTL/dedupe registry.
- `src/core/relay.c` — opaque room-pairing relay ("SNRL" handshake + room id) forwarding bytes unchanged; TLS stays end-to-end.
- `src/transport/connection.c` — connection/listener lifecycle, op queue, deadlines, cancel, poll loop, framed send/recv, TLS operation integration, peer detachment on close.
- `src/transport/socket_posix.c` — non-blocking TCP/UDP POSIX sockets (poll, timeouts, partial I/O, SIGPIPE-safe).
- `src/transport/socket_windows.c` — Winsock equivalent (cross-built with MinGW, runtime NOT TESTED).
- `src/transport/frame.c` — 8-byte frame header encode/decode (version 1, 64 MiB hard limit).
- `src/transport/tls.c` — OpenSSL 3.x TLS 1.3 backend: verification, SNI, non-blocking handshake/shutdown/IO, optional mTLS, SHA-256 fingerprint capture/pinning; stubs when built without TLS.
- `tests/` — unit + integration tests; `examples/consumer/` — external consumer; `.circular/` — process records.

Opaque handles are defined only in internal headers. Public headers expose no implementation structures.

## Dependency policy
- OpenSSL 3.x only (optional via `-DSECNET_WITH_TLS=OFF`). No custom cryptography.
- No dependency on `libbenc` or Securitor.
- TLS 1.3 protects the channel; application content encryption remains the application's responsibility.
- STUN Binding (RFC 5389) is implemented as a standalone client primitive (`secnet_stun_binding`); full ICE/TURN remains deferred (`.circular/DECISIONS.md` D-002).
