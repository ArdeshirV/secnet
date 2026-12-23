# libsecnet — Cross-Platform Secure Networking Library

Independent C11 networking library (current release: **1.1.8**, ABI version 2).

## Current scope (implemented)
- Public messaging helpers: `secnet_connection_send_message` / `secnet_connection_recv_message` (flag 0x10 frames).
- File SHA-256 integrity and optional pin, authenticated relay rooms, `secnet` CLI executable, pure-C SHA-256/HMAC fallback.
- Public C ABI header: `include/secnet/secnet.h` (78 `SECNET_API` functions); static and shared libraries; CMake package export (`find_package(secnet)` / `secnet::secnet`); pkg-config.
- Context create/destroy/start/stop lifecycle, events, argument validation, error strings.
- Non-blocking TCP transport (IPv4/IPv6) with partial I/O and timeouts; POSIX verified, Windows Winsock layer cross-built and Windows publication helpers run under Wine (full Windows network runtime not verified).
- Generic 8-byte frame header codec (version + 64 MiB hard payload limit) and framed send/recv over TCP/TLS.
- Async operations: `secnet_connection_send_async`, cancel, deadlines, bounded queue/backpressure, `secnet_context_poll`.
- TLS 1.3 via OpenSSL 3.x: chain/hostname/IP verification, SNI, non-blocking handshake/shutdown, TLS-aware sync/async/framed I/O; optional mutual TLS (client cert/key + server `require_client_cert` with CA trust) and SHA-256 fingerprint extraction/pinning (`secnet_connection_tls_peer_fingerprint`).
- Peer and Session lifecycle (`src/core/peer.c`): opaque peer/session handles, registries, connection/TLS association, establish/close state transitions.
- Generic transfer engine (`src/core/transfer.c`): framed DATA/ACK messages, chunking, sequence checks, progress callbacks, cancel/pause/resume.
- File transfer (`src/core/file.c`): framed META/RESUME/DATA/FIN/ERR protocol, caller-provided destination directory, safe filename validation (no separators/control/`.`/`..`), no silent overwrite, `.part` temp file with atomic no-overwrite publication (POSIX `openat(O_NOFOLLOW)`/`linkat`; Windows handle-based reparse/containment checks + `SetFileInformationByHandle` rename), optional resume from existing `.part`, 64-bit overflow-safe size/offset handling, max-size and chunk limits.
- Async file transfer failure semantics: META-stage and FIN-stage interrupt/malformed/lost-ACK handling, bounded one-step polls, pause/resume preserving state, cancel in all non-terminal states, no unverified publication (see `docs/API_SPECIFICATION.md` and `docs/PROTOCOL.md`).
- Async file transfer API: `secnet_file_start_async`, `secnet_file_poll_async`, `secnet_file_pause_async`, `secnet_file_resume_async`, `secnet_file_async_state_of` (non-blocking, reuse same protocol/integrity/resume/publication).
- STUN Binding client (`secnet_stun_binding`, RFC 5389) for public endpoint discovery; ICE/TURN deferred (`docs/STUN_ICE_TURN.md`, `docs/ICE_TURN_ROADMAP.md`).
- Cross-network validation between independent Docker network namespaces (`docs/CROSS_NETWORK_VALIDATION.md`); simulated, not a substitute for two physical devices.
- LAN discovery (`src/core/discovery.c`): IPv4 UDP broadcast + dual-stack IPv6 (loopback `::1`, link-local `ff02::1` multicast) SNPD announcements, peer registry with dedupe/TTL/max peers, start/poll/announce/get_peers/stop. Discovery is not authentication.
- Relay readiness (`src/core/relay.c`): opaque room-pairing relay that forwards encrypted bytes only; TLS remains end-to-end. ICE/TURN deferred; STUN Binding primitive in `secnet_stun_binding` (see `.circular/DECISIONS.md` D-002).

## Documentation
- `docs/API_REFERENCE.md` (all 78 public functions), `docs/STUN_ICE_TURN.md`, `docs/ICE_TURN_ROADMAP.md`, `docs/CROSS_NETWORK_VALIDATION.md`, `docs/SECURITY_REVIEW_PACKAGE.md`, `docs/FUZZING.md` (fuzz targets and campaigns), `docs/PERFORMANCE.md` (baseline measurements), `docs/PROTOCOL.md` (wire formats), `docs/API_SPECIFICATION.md`, `docs/CLI_REFERENCE.md`, `docs/TROUBLESHOOTING.md`, `docs/PLATFORM_SUPPORT.md`, `docs/THREADING.md`, `docs/SECURITY_REVIEW.md`

## v1.1.9 compatibility notes
- ABI version remains 2. All 77 functions from 1.0.x are unchanged; `secnet_stun_binding()` is added (78 `SECNET_API` functions total). No source or binary migration is required for existing 1.0.x consumers.
- Wire protocol META/RESUME/DATA/FIN/ERR is unchanged.
- STUN Binding client (RFC 5389) is implemented as a standalone primitive; ICE/TURN remains deferred (see `docs/STUN_ICE_TURN.md`). LAN discovery and direct/relay transfers remain the supported networking paths.
- Validation limits: Linux x86_64 main/ASan/UBSan/TSan 31/31 and TLS-off/pure-C 14/14 verified; native macOS and Windows MSVC CI verified; Android 13 x86_64 emulator validated (TLS 1.3 + async file + discovery); MinGW/Wine and cross-builds verified. Physical two-device LAN, iOS runtime (no SDK), Android physical/arm64 runtime, and an independent security audit remain outstanding (see `docs/PLATFORM_SUPPORT.md`).

## Command-line tool
Building the project produces `secnet` (also installed to `bin/`):
```sh
secnet version
secnet interfaces
secnet listen --port 47700 --cert server.pem --key server.key --recv-dir /tmp/recv --expect-message --message hi
secnet connect --host 127.0.0.1 --port 47700 --ca ca.pem --sni localhost --message hello --send-file file.bin
secnet discover --peer-id hostA --seconds 10
# secrets can stay out of process listings:
SECNET_KEY=shared-secret secnet relay --port 47900 --auth-env SECNET_KEY
# Relay path (TLS stays end-to-end) — two shells:
SECNET_KEY=shared-secret secnet connect --relay 127.0.0.1 --relay-port 47900 --room r1 --relay-auth-env SECNET_KEY --ca ca.pem --sni localhost --message hi
SECNET_KEY=shared-secret secnet listen --relay 127.0.0.1 --relay-port 47900 --room r1 --relay-auth-env SECNET_KEY --cert server.pem --key server.key --expect-message
```
Coordinates TLS 1.3 sessions, fingerprint display/pinning, messages, file transfer with SHA-256 verification, LAN discovery and authenticated relay pairing. `--help` lists all options.

## Documentation
- `docs/ARCHITECTURE.md`, `docs/API_SPECIFICATION.md`, `docs/PLATFORM_SUPPORT.md`, `docs/THREADING.md`
- Examples and external consumer: `examples/README.md`, `examples/consumer/`
- Project records: `.circular/` (`NEXT_AGENT.md` is the handoff document)

## Not yet implemented / not verified
- Physical two-device LAN / Internet/WAN networking (loopback, host Wi-Fi and Docker network namespaces tested; see `docs/CROSS_NETWORK_VALIDATION.md`).
- ICE/TURN and full NAT traversal (only RFC 5389 STUN Binding primitive implemented; deferred).
- General thread safety (single-threaded per Context; see `docs/THREADING.md`); TSan passes on the single-threaded test suite.
- Native iOS runtime (no SDK on build host); Android physical-device/arm64 runtime and app-sandbox integration; independent security audit; long-running fuzzing.

Synchronous TCP/TLS/transfer/file APIs block the calling thread until completion or timeout; async operations advance through `secnet_context_poll`.

## Build

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

Sanitizer build:

```sh
cmake -S . -B build-asan -DSECNET_ENABLE_SANITIZERS=ON
cmake --build build-asan
ctest --test-dir build-asan --output-on-failure
```

## Two-device validation tool
```sh
cmake -S . -B build -DSECNET_BUILD_TOOLS=ON && cmake --build build -j
# Device A
./build/secnet_netcheck server --certdir build/test-certs --outdir /tmp/recv --bind 0.0.0.0 --port 47600 [--async]
# Device B (copy build/test-certs; use a cert whose SAN matches A, or --sni)
./build/secnet_netcheck client --host <A_IP> --certdir build/test-certs --port 47600 --sni localhost [--bytes N] [--async] [--pause]
```
`netcheck` also supports `discover --peer-id ID` and `--cancel-after N`. See `docs/REAL_WORLD_VALIDATION.md`.

## Build options
| Option | Default | Meaning |
|---|---|---|
| `SECNET_WITH_TLS` | `ON` | TLS 1.3 via OpenSSL 3.x (requires OpenSSL 3 dev package) |
| `SECNET_HASH_USE_OPENSSL` | `ON` (OFF when cross-compiling) | Use OpenSSL for SHA-256/HMAC when TLS is off; OFF uses the bundled pure-C implementation |
| `SECNET_BUILD_TESTS` | `ON` | Build the CTest suite |
| `SECNET_BUILD_SHARED` | `ON` | Build `libsecnet` shared library |
| `SECNET_BUILD_CLI` | `ON` | Build the `secnet` CLI executable |
| `SECNET_ENABLE_SANITIZERS` | `OFF` | ASan/UBSan for tests (non-MSVC) |
| `SECNET_BUILD_FUZZ` | `OFF` | Clang libFuzzer harnesses (`tests/fuzz/`) |
| `SECNET_BUILD_TOOLS` | `OFF` | Build `tools/netcheck.c` real-world validation tool |

## API principles
- C ABI with opaque `secnet_context_t`.
- `secnet_config_t` carries `struct_size` and `abi_version` for compatibility.
- All functions validate arguments and return `secnet_status_t`.
- Strings returned by the library are static and owned by the library.
- Callbacks execute synchronously in the calling thread during this stage.
- Destroying a context while running is allowed but callers should `secnet_stop` first.

## License
LGPL-2.1 (see `LICENSE`).
