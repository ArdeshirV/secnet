# Real-World Validation Report (1.1.8)

## Test environment discovered
- Host: single Linux x86_64 machine (`HP-ProDesk-600-G5-SFF`, kernel 7.0.0-48-generic, GCC 15.2.0, CMake 4.2.3, OpenSSL 3.5.5).
- Interfaces: `lo` (127.0.0.1/8, ::1/128), Wi-Fi `wlxe84e06354bed` 10.194.248.169/24 (UP), `eno1` DOWN, `docker0` DOWN.
- **Second independent physical device: NOT AVAILABLE.** No remote test host or credentials were provided.
- Therefore all runtime results below are on the single host: loopback, and the host's own non-loopback interface IP (10.194.248.169). They exercise the full socket/TLS stacks but NOT a link between two distinct machines.

## Tool
`tools/netcheck.c` (built with `-DSECNET_BUILD_TOOLS=ON`) — uses only `<secnet/secnet.h>`:
- `server --certdir DIR --outdir DIR [--bind IP] [--port N] [--mtls-ca CA] [--bytes N] [--async]`
- `client --host IP --certdir DIR [--port N] [--sni NAME] [--mtls-cert F --mtls-key F] [--slow-ms N] [--bytes N] [--async] [--pause] [--cancel-after N]`
- `discover --peer-id ID [--port N] [--service-port N] [--seconds N]`

`--async` drives the async file-transfer API on the sender and/or receiver;
`--pause` pauses and resumes the sender mid-transfer; `--cancel-after N`
cancels the sender after N bytes and prints the resulting state; `--bytes N`
sets the generic-transfer and file-transfer size; both sides print the
SHA-256 of the transferred file for comparison.

It performs: TCP connect/accept → TLS 1.3 handshake via `secnet_session_establish` → generic transfer 64 KiB in 4 KiB chunks with per-byte pattern verification → 64 KiB file transfer → session close → teardown.

## Results (2026-12-20, single host)
| Scenario | Result | Evidence |
|---|---|---|
| TCP + TLS 1.3 server-auth, loopback 127.0.0.1 | PASS | `SESSION ESTABLISHED`, `TRANSFER OK (65536 bytes)`, `FILE OK (... 65536 bytes)`; received file byte-for-byte equals sender pattern (SHA-256 prefix 0a5c0063…). Client prints `SERVER authenticated=1 fingerprint=...` after verifying the server chain/hostname; server prints `PEER authenticated=0` because no client certificate was presented (expected). |
| TCP + TLS 1.3 over Wi-Fi interface IP 10.194.248.169 with SNI `localhost` | PASS | same workflow (server `PEER authenticated=0 fingerprint=...` without client cert; mTLS row shows `authenticated=1`) |
| mTLS (client cert + server `require_client_cert`), SNI `localhost` | PASS | `SESSION ESTABLISHED`, transfer + file OK, server prints `PEER authenticated=1` with client cert fingerprint |
| Certificate verification negative: IP 10.194.248.169 with SNI = IP (not in cert SAN) | PASS (correctly rejected) | client `TLS/session establish failed` |
| LAN discovery (two processes on same host, port 47899, broadcast) | PASS | alpha saw `PEER beta host=10.194.248.169 service_port=47781`; beta saw alpha 47780 |
| Relay pairing/forwarding | PASS | `relay_tests` (opaque bytes) and `relay_tls_tests` (full TLS 1.3 handshake + framed data both directions through relay, client fingerprint captured) |
| Interruption/recovery | PASS | `netcheck` server SIGKILLed mid file transfer: client exits cleanly (SECNET_ERR_IO, exit 1) instead of dying on SIGPIPE (fixed); abort/connect failures/reconnect covered by CTest |
| Async file transfer + pause/resume (256 KiB, loopback, TLS) | PASS | `netcheck --async --bytes 262144 --pause`: client `FILE SENT (async, 262144 bytes, sha256=ba1faf7e..., paused=1)`, server `FILE OK (... sha256=ba1faf7e..., mode=async)`; hashes match |
| Cancel mid-transfer (256 KiB, cancel after 64 KiB) | PASS | client `FILE CANCELLED (state=6 transferred=65536)`; server reports file receive failure; destination `.part` remains (65536 bytes), final file not published |
| CI loopback smoke (`netcheck --async --pause --bytes 131072`) | PASS | linux job runs server/client and asserts `FILE SENT (async`, `FILE OK`, `mode=async` |
| TLS-off build | PASS | CTest 14/14 |
| ASan/UBSan, TSan | PASS | CTest 31/31 each (1.1.8) |

## Cross-container network validation
Reproduce with `scripts/validate_cross_containers.sh`. See `docs/CROSS_NETWORK_VALIDATION.md`: two Docker containers on independent
network namespaces passed IPv4/IPv6 TCP+TLS async transfers (SHA-256 matched),
pause/resume, and IPv4 LAN discovery. This is simulated multi-host evidence,
not physical-device validation.

## NOT TESTED (documented, not claimed)
- Two independent physical devices (no second device available).
- Wi-Fi client isolation / VLAN / OS firewall blocking of broadcast or connections.
- Real WAN/Internet links, NAT traversal (deferred).
- Native iOS/Android device runtime (Linux, hosted macOS and hosted Windows CI are covered by automated tests; see `docs/PLATFORM_SUPPORT.md`).
- Disk-full and interrupted-transfer resume on real filesystem (resume logic covered by protocol checks, no dedicated test).

## Reproducible two-device procedure (physical hardware required; NOT yet performed)
Prerequisites: two independent machines on the same L2 LAN (wired or Wi-Fi without
client isolation); UDP 47820 and TCP 47600 open in host firewalls; same secnet
source revision built on both; a server certificate whose SAN contains device A's
IP or DNS name (test certs only have `DNS:localhost,IP:127.0.0.1` — regenerate
`build/test-certs` with device A's IP and keep `ca.pem` on both devices; never
disable verification).

Device A (server; use `--bind ::` for IPv6):
```sh
cmake -S . -B build -DSECNET_BUILD_TOOLS=ON && cmake --build build -j
./build/secnet_netcheck server --certdir build/test-certs --outdir /tmp/recv --bind 0.0.0.0 --port 47600 --async --bytes 1048576
```
Device B (client; copy `build/secnet_netcheck` and `build/test-certs`):
```sh
./build/secnet_netcheck client --host <DEVICE_A_IP> --certdir build/test-certs --port 47600 --sni localhost --bytes 1048576 --async --pause
```
Expected output:
- Device B: `SESSION ESTABLISHED`, `FILE SENT (async, 1048576 bytes, sha256=<H>, paused=1)`, `SERVER authenticated=1 fingerprint=<F16>...`, `CLIENT DONE`.
- Device A: `TRANSFER OK`, `FILE OK (..., sha256=<H>, mode=async)`, `PEER authenticated=0` (non-mTLS) or `1` with `--mtls-ca build/test-certs/ca.pem` on A and `--mtls-cert/--mtls-key` on B, `SERVER DONE`.
- Compare `<H>` on both sides (must match) and compare the client's `SERVER fingerprint` prefix with `openssl x509 -in build/test-certs/server.pem -noout -fingerprint -sha256`.

Cancel / interruption check:
```sh
./build/secnet_netcheck client --host <DEVICE_A_IP> --certdir build/test-certs --port 47600 --sni localhost --bytes 1048576 --cancel-after 131072
# expect: FILE CANCELLED (state=6 transferred=...); server reports receive failure; no published file
```
Reconnect: rerun the client against the same server invocation or restart the
server; `tests/integration/test_tls.c` covers reconnection semantics.

Discovery (both devices, same L2 subnet, UDP 47820 open):
```sh
./build/secnet_netcheck discover --peer-id deviceA --port 47820 --service-port 47600 --seconds 10
./build/secnet_netcheck discover --peer-id deviceB --port 47820 --service-port 47601 --seconds 10
```
Expected: each prints `PEER <other-id> host=<ip> service_port=<port>` for IPv4 and
(multicast) `PEER <other-id> host=fe80::...%<iface> ...`.

IPv6: run server with `--bind ::` and client with `--host <DEVICE_A_IPv6>`; link-local
addresses need a zone (`%eth0`/`%en0`) which is supported by the socket layer and
reported by discovery.

### Results template (fill from actual device runs)
| Field | Device A | Device B |
|---|---|---|
| OS/version, arch | | |
| Interface name / IPs (v4, v6 LL) | | |
| Topology (switch/AP, firewall) | | |
| Command used | | |
| Session/TLS established (y/n) | | |
| `SERVER`/`PEER` fingerprint prefix | | |
| Transfer size / duration / throughput | | |
| SHA-256 (both sides) | | |
| Pause/resume and cancel results | | |
| Discovery peers observed | | |
| Interruption/reconnect result | | |
| Peak RSS (optional) | | |
| Logs path | | |
