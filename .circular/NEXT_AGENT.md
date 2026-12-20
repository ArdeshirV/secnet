# NEXT_AGENT.md — Handoff for libsecnet Autonomous Completion

## Project Identity
- **Repository**: `ArdeshirV/secnet`
- **Location**: `/home/asohishn/Documents/Projects/C-C++/Plain C++/secnet`
- **Primary Branch**: `main`
- **Remote**: `origin` → `https://github.com/ArdeshirV/secnet.git`
- **Current Version**: `0.2.26` (released, tag `v0.2.26`; ABI 2)
- **Latest Verified Commit**: release 0.2.26 commit (see `git log -1`), tagged `v0.2.26`.

## Milestone Status
- **M0 Foundation**: COMPLETE
- **M1 Runtime + Async + Framing**: VERIFIED
- **M2 POSIX TCP**: VERIFIED
- **M3 Framing**: VERIFIED
- **T-007 TLS 1.3**: COMPLETED (Linux loopback-verified, mutual TLS not implemented)
- **Stage 1 Core Stabilization**: COMPLETE
- **Stage 2 Peer/Session**: COMPLETE
- **Stage 3 T-012 Generic Transfer Engine**: COMPLETE (Linux loopback-verified over TLS 1.3)
- **Stage 4 T-013 File Transfer**: COMPLETE (forked TLS sender/receiver, 1024-byte file, overwrite rejection verified)
- **Stage 5 T-014 LAN Discovery**: COMPLETE (IPv4 broadcast SNPD discovery, loopback-verified, TTL/dedupe)
- **Stage 6 T-015 Relay Readiness**: COMPLETE (opaque room-pairing relay preserving end-to-end TLS; STUN/ICE/TURN deferred, DECISIONS.md D-001)
- **Stage 7 TLS Hardening**: COMPLETE (optional mTLS, client certs, require_client_cert, SHA-256 fingerprint extraction + pinning)
- **Stage 8 Cross-Platform Portability**: COMPLETE (Windows ws2_32 link fix, macOS SIGPIPE portability, MinGW + aarch64 cross-builds TLS-off, docs/PLATFORM_SUPPORT.md)
- **Stage 9 Public API & Integration**: COMPLETE (CMake package export, examples/consumer external consumer verified, docs/THREADING.md, README updated)
- **Stage 10 Build/CI/Packaging/Docs**: COMPLETE (CI workflow, Persian README, changelog, final verification)

## Current Stage
**0.1.1 released.** Remaining work is deferred/verification items only (see Known Failures/Limitations and RELEASE_CHECKLIST.md).

## Active Implementation Task
None — roadmap stages 1-10 complete for initial scope. Deferred/verification items:
- Windows/macOS/Android/iOS runtime verification (only MinGW/aarch64 cross-builds TLS-off).
- Real LAN/WAN testing; STUN/ICE/TURN (DECISIONS.md D-001).
- Thread safety/TSan (single-threaded per Context documented in docs/THREADING.md).
- Performance/resource benchmarks.
- Optional: file integrity hash, async file/discovery APIs.
0.1.0 is released; two-device validation and non-Linux runtime remain NOT TESTED (documented in docs/REAL_WORLD_VALIDATION.md).

## Files Modified in Stage 10 (committed)
- `.github/workflows/ci.yml` — CI (new)
- `README.md.fa`, `CHANGELOG.md`, `docs/API_SPECIFICATION.md` — updated documentation

## Build Directory / Commands
- **Build**: `build/`
- **Command**: `cmake -S . -B build && cmake --build build`
- **Test Command**: `ctest --test-dir build --output-on-failure`
- **Sanitizers**: `cmake -S . -B build-asan -DSECNET_ENABLE_SANITIZERS=ON && cmake --build build-asan && ctest --test-dir build-asan --output-on-failure`
- **TLS-off**: `cmake -S . -B build-notls -DSECNET_WITH_TLS=OFF && cmake --build build-notls && ctest --test-dir build-notls --output-on-failure`

## Dependencies
- **OpenSSL**: 3.5.5 (system, via `find_package(OpenSSL 3.0 REQUIRED)`)
- **CMake**: 4.2.3
- **GCC**: 15.2.0

## Last Successful Build / Test
- **Main Build**: PASS; CTest 19/19 PASS
- **ASan/UBSan**: PASS 19/19, no leaks
- **TLS-off Build**: PASS 9/9
- **Install + external consumer**: PASS (consumer runs TLS transfer)
- **Cross-builds**: MinGW Windows x86_64 (TLS off) PASS; aarch64 Linux (TLS off) PASS

## Known Failures / Limitations
- Platform status: see docs/PLATFORM_SUPPORT.md (Windows/aarch64 BUILT cross TLS-off only; macOS/Android/iOS NOT VERIFIED)
- Real LAN/Internet networking: NOT TESTED
- Mutual TLS: IMPLEMENTED optional (client certs + server require_client_cert + fingerprint pinning), loopback-verified
- Thread-safety contract: NOT ESTABLISHED (tests fork separate processes, not threads)
- TSan: build passes 19/19 (fork-based tests; concurrent multi-thread API use not supported/documented)
- Transfer: duplicate chunk re-ACK; no retransmission/timeout resume; synchronous ACK-per-chunk requires concurrent sender/receiver
- File transfer: blocking API; SHA-256 integrity in FIN + optional expected_sha256 pin; resume via existing .part; safe filename validation; POSIX symlink/TOCTOU hardening (openat O_NOFOLLOW, fstatat, linkat); Windows check-then-rename
- LAN discovery: IPv4 broadcast only; no IPv6/multicast; not authenticated (by design)
- Relay: opaque room-pairing relay with optional HMAC-SHA256 room auth (SNRA); legacy pairing unauthenticated; STUN/ICE/TURN deferred (D-001); real WAN not verified

## Decisions Already Made
1. TLS 1.3 only (min=max=TLS1_3_VERSION) via OpenSSL 3.x
2. Certificate verification enabled by default; no insecure bypass mode
3. `max_queued_bytes` default = 4 MiB, validated non-zero
4. `secnet_connection_close` invalidates handle before callbacks (fixes UAF)
5. TLS attached existing Connection; async ops use existing op queue
6. Windows socket stub present but NOT_TESTED
7. Test certificates generated on-demand in build dir (keys not committed)
8. Peer/Session/Transfer registries are doubly-linked lists in Context
9. Cleanup order: transfers → connections → sessions → peers → listeners
10. Peer destroy force-cleans connection reference
11. Transfer protocol: existing frame header; DATA flag 0x01 payload `[seq:u32be][data]`, ACK flag 0x02 payload `[seq:u32be]`; sender waits for ACK per chunk; max chunk 1 MiB; max total 64 GiB
12. `secnet_session_destroy` allowed in any state except ESTABLISHING
14. Peer authentication: peer->authenticated is set to 1 (state SECNET_PEER_AUTHENTICATED) only when a peer certificate fingerprint was captured during TLS handshake and stored in peer->cert_fingerprint; server side without client cert remains authenticated=0.
13. File protocol flags META 0x03, RESUME 0x04, DATA 0x05, FIN 0x06, ERR 0x07; relative offsets are absolute file offsets; receiver writes `<dest>.part` then renames; never overwrites; filename must have no path separators
14. Discovery uses IPv4 UDP broadcast on configurable port, message "SNPD" ver+flags+service_port+name; discovery is NOT authentication
15. Relay forwards opaque bytes between two halves paired by room id after "SNRL"+len+room handshake; TLS stays end-to-end; no plaintext access
16. mTLS: client cert_key optional in client mode; server require_client_cert=1 requires CA and sets SSL_VERIFY_FAIL_IF_NO_PEER_CERT; fingerprint = lowercase hex SHA-256 of peer leaf cert; pin mismatch -> SECNET_ERR_AUTH

## Decisions Open
1. Thread-safety model (single-threaded Context vs per-Connection locks)
2. Mutual TLS implementation approach
3. File integrity hash (deferred)
4. Relay/NAT integration boundary (established protocols vs custom relay)
5. Async vs blocking file/discovery APIs

## Next Exact Implementation Action
No mandatory implementation remaining for 0.2.x on Linux. When a second host or native Windows/macOS environment is available, run docs/REAL_WORLD_VALIDATION.md procedures; keep 1.0/release claims blocked until then. Optional further hardening: parser fuzz sweeps for relay authenticated tag edge cases or file metadata.

## Next Exact Verification Command
```bash
cmake --build build && ctest --test-dir build --output-on-failure
cmake --build build-asan && ctest --test-dir build-asan --output-on-failure
cmake --build build-notls && ctest --test-dir build-notls --output-on-failure
```

## Next Git Operation
If resuming: `git fetch origin && git status`, verify `git log origin/main -1`, run `cmake --build build && ctest --test-dir build --output-on-failure`.

## Unfinished/Uncommitted Changes
None after release commit (working tree clean). Check `git status` first if resuming.
