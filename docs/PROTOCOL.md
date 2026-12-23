# Wire Protocol (1.1.8)

All multi-byte integers are big-endian. Frames use the 8-byte header
(`secnet_frame_encode`): version(1), flags(1), payload length(u32), reserved.
Hard payload cap: 64 MiB; effective cap: `max_message_size` (default 16 MiB).

## File transfer
Frames over `secnet_connection_send_frame`/`recv_frame`:
| Flag | Name | Payload |
|---|---|---|
| 0x03 | META | name_len(u16) + total_size(u64) + name(name_len ASCII/UTF-8, validated) |
| 0x04 | RESUME | offset(u64) — receiver's current `.part` length |
| 0x05 | DATA | offset(u64) + data (absolute file offset; sequential) |
| 0x06 | FIN | total_size(u64) + SHA-256(32 bytes) |
| 0x07 | ERR | status(u32) |

- Sender computes SHA-256 of the complete file before META. On receiver error
  before META (missing source, size limit) the sender sends ERR with the status.
- Receiver validates name (no `/`, `\`, NUL, control chars, `.`, `..`), requires
  an existing destination directory, refuses existing destination
  (`SECNET_ERR_EXISTS`), writes `<name>.part` (POSIX: `openat(O_NOFOLLOW)`, rejects symlinked `.part`;
  destination checked with `fstatat(AT_SYMLINK_NOFOLLOW)`), hashes the content
  (including the pre-existing `.part` prefix when resuming), verifies FIN total
  and SHA-256 (mismatch -> `SECNET_ERR_INTEGRITY`, corrupt `.part` removed), and
  publishes with `linkat()`+`unlinkat()` on POSIX (atomic no-overwrite), falling
  back to `renameat2(RENAME_NOREPLACE)` on Linux/Android when `linkat()` returns
  `EPERM`/`EACCES`/`EOPNOTSUPP`/`ENOSYS` (SELinux and some filesystems deny hard
  links; the fallback is atomic no-overwrite and verified on Android 13); Windows
  opens the `.part` and destination directory with `CreateFileW` +
  `FILE_FLAG_OPEN_REPARSE_POINT`, rejects reparse points and non-regular files,
  verifies the `.part` final path is contained directly in the destination
  directory, and publishes via `SetFileInformationByHandle(FileRenameInfo)` with
  `ReplaceIfExists = FALSE` (atomic no-overwrite; `ERROR_ALREADY_EXISTS` /
  `ERROR_FILE_EXISTS` / `ERROR_ACCESS_DENIED` map to `SECNET_ERR_EXISTS`).
  `CreateFileW` for the destination directory requires it to be a real
  directory (not a junction/symlink). Cleanup uses `FileDispositionInfo` after
  the same handle validation; all names are UTF-8 to UTF-16 converted and
  validated by `secnet_file_filename_safe` (no separators/traversal).
- Optional `expected_sha256` pin: receiver also rejects files whose digest does
  not match the pin (`SECNET_ERR_INTEGRITY`).
- SHA-256 uses OpenSSL EVP when available, otherwise the bundled FIPS 180-4
  implementation (`src/core/hash.c`); verified against standard vectors.

### Size and offset arithmetic
- All sizes, offsets and totals are 64-bit. Receiver duplicate detection uses
  `chunk_off <= transferred && data_len <= transferred - chunk_off` (no
  wrap-around), and the total check uses `data_len > total_size - transferred`
  with an explicit `transferred > total_size` guard. A near-`UINT64_MAX` DATA
  offset is rejected (`SECNET_ERR_INVALID_STATE`), not misread as a duplicate.
- Zero-length files are valid: META total 0, immediate FIN with the empty
  SHA-256 (`e3b0c442...`), receiver publishes a 0-byte destination.
- Sender files above `max_size` (including `> 4 GiB`) are rejected with
  `SECNET_ERR_LIMIT` before any META frame is sent; receiver META totals above
  `max_size` are rejected with `SECNET_ERR_LIMIT`.

### Async failure behavior
- Partial META/DATA/FIN payloads are buffered across poll timeouts and resumed; a disconnected or malformed partial frame fails the transfer (`SECNET_ERR_IO` / `SECNET_ERR_INVALID_STATE`) and is never published.
- Receiver validates the `name_len` field against the META payload length (`name_len + 10 == payload_len`) and rejects non-safe names with `SECNET_ERR_INVALID_ARGUMENT` and an ERR frame.
- Stale `.part` files larger than the declared total are rejected (`SECNET_ERR_INVALID_STATE`) and removed; smaller `.part` files are resumed after re-hashing the existing prefix.
- A FIN with a wrong total, wrong digest or failed `expected_sha256` pin never publishes; the `.part` is removed on integrity failure.
- After publish, a lost or failed final ACK does not roll back the published file; the receiver reports COMPLETED, the sender times out/fails and may resume.

## Frame error handling
Invalid frame version, oversized declared length, or timeout after reading part of a
frame is treated as a fatal framing error: the receiver marks the connection
`SECNET_CONN_FAILED` and later reads/writes return `SECNET_ERR_INVALID_STATE`.
Timeout with no bytes of the header read keeps the connection usable.

## Messaging
Flag `0x10`: payload is the UTF-8/binary message bytes (opaque). Convenience API:
`secnet_connection_send_message` / `secnet_connection_recv_message`.

## Generic transfer
DATA flag `0x01`: seq(u32) + data; ACK flag `0x02`: seq(u32). Sender waits for
matching ACK per chunk; duplicate seq at receiver is re-ACKed and reported as
`SECNET_ERR_AGAIN`.

## Discovery
`"SNPD"` + version(1) + flags(1) + service_port(u16) + peer_id_len(1) + peer_id.
Sent over IPv4 UDP broadcast (255.255.255.255) and, when a dual-stack IPv6 UDP
socket could be bound on the same port, over IPv6 loopback `::1` and link-local
all-nodes multicast `ff02::1`. Receivers accept from both stacks; peers deduped
by peer_id (first-seen address kept), self announcements ignored, expire after
`peer_ttl_ms`; not authentication. IPv6 link-local source addresses are reported with a zone suffix
(`fe80::...%ifname` or `%scopeid`); multicast announcements use the first UP
multicast-capable non-loopback interface when present, otherwise loopback.

## Relay
- Legacy: `"SNRL"` + room_len(1) + room (1..32 bytes). Accepted only when the
  relay has no `auth_secret`.
- Authenticated: `"SNRA"` + room_len(1) + room + HMAC-SHA256(32) where key is
  the shared secret and message is `"SNRA"`+room_len+room. Relay with
  `auth_secret` rejects legacy and wrong-tag handshakes and closes the half.
- Two halves with the same room are paired; bytes are forwarded unchanged
  (TLS remains end-to-end). 64 KiB per-half buffers, max 16 pairs. Unpaired
  halves are closed after 30 seconds of inactivity to bound resources.
