# Cross-Container (Independent Network Namespace) Validation

Physical two-device hardware was unavailable, so LAN behavior was validated
between two Docker containers on separate network namespaces connected by a
Linux bridge (each container has its own interface, IP and routing table; the
host loopback is not involved). This is stronger than loopback-only testing
but is **not** physical-device or heterogeneous-OS validation.

## Environment
- Host: Ubuntu 26.04, Docker 29.10.2, bridge network `secnet-lan` (172.30.0.0/24)
  and IPv6-enabled `secnet-v6` (172.31.0.0/24, fd00:1::/64).
- Containers: `ubuntu:24.04`, GCC 13, OpenSSL 3 (Ubuntu 24.04 packages);
  binaries built inside the container from the same source tree
  (`-DSECNET_BUILD_TOOLS=ON`). Test certificates: SAN
  `DNS:localhost,IP:127.0.0.1,IP:172.30.0.2`.
- Netcheck `--sni localhost` uses `--host` for TCP and SNI/verification name
  for TLS (fixed during this validation; previously `--sni` replaced the TCP
  destination).

## Results (2026-12-22)
| Scenario | Result | Evidence |
|---|---|---|
| IPv4 TCP + TLS 1.3 + async 1 MiB transfer with `--pause` (172.30.0.2 ↔ 172.30.0.3) | PASS | client `FILE SENT (async, 1048576 bytes, sha256=8d033712..., paused=1)`; server forked async receiver published 1048576-byte file |
| IPv4 async 512 KiB transfer | PASS | client `sha256=1759407f...`, server `FILE OK (... sha256=1759407f..., mode=async)`; server `sha256sum` identical |
| IPv6 TCP + TLS 1.3 + async 64 KiB transfer (fd00:1::2 ↔ fd00:1::3) | PASS | client `FILE SENT (... sha256=0a5c0063...)`, server `FILE OK (... sha256=0a5c0063..., mode=async)` |
| LAN discovery (IPv4 broadcast + IPv6 `ff02::1`, UDP 47820) | PASS | A saw `PEER contB host=172.30.0.3` and `PEER contB host=fe80::887:8bff:fed3:efec%eth0`; B saw `PEER contA host=172.30.0.2` and `PEER contA host=fe80::3ca0:daff:fe6d:b573%eth0` (link-local IPv6 scope suffix preserved; duplicates deduplicated per peer id) |
| Connection cleanup | PASS | server/client processes exit 0; no orphan sockets or `.part` files |

## Limitations of this evidence
- Same kernel and OS family on both ends; Docker bridge rather than Wi-Fi/AP.
- IPv6 multicast discovery (`ff02::1`) was exercised across the bridge and
  produced link-local peers with `%eth0` scope suffixes; IPv6 TCP unicast was
  exercised with a TLS async transfer and matching SHA-256.
- Real Wi-Fi/WAN, firewall, client isolation and heterogeneous OS
  (Windows/macOS) LAN links remain to be validated on physical hardware.
- Physical two-device validation is still recorded as NOT PERFORMED.

## Reproduction
`scripts/validate_cross_containers.sh [ubuntu:24.04]` builds `secnet_netcheck`
inside the image, creates two containers on a dedicated bridge network with
distinct IPs and network namespaces, runs the IPv4 TLS async pause transfer and
IPv4 discovery exchange, and tears everything down. The script documents the
simulated-evidence boundary in its output.

## Scripted re-run (2026-12-22)
`sh scripts/validate_cross_containers.sh` reproduced: IPv4 TLS async pause
transfer 1 MiB (SHA-256 match), IPv6 TLS async 64 KiB (SHA-256 match), IPv4 +
IPv6 discovery peer exchange, clean teardown (exit 0).
