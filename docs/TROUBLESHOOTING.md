# Troubleshooting

## TLS handshake fails
- `secnet: TLS/session establish failed` — certificate chain/hostname mismatch, untrusted CA, expired cert, wrong `--sni`, or pin mismatch. Verify the cert SAN contains the name/IP you pass or the `--sni` name; never disable verification.
- Mutual TLS required by server: client must pass `--ca`? For listen use `--ca` to enable `require_client_cert`; the client needs a matching client cert issued by that CA.
- Peer fingerprint on the server side is empty in server-auth-only sessions (no client certificate was presented).

## Connection refused / timeout
- Check listener is bound to the reachable interface (`--bind 0.0.0.0`) and firewall allows the port.
- `connect failed: io error` means TCP connect failed; wrong host/port or peer down.

## File transfer
- `already exists` (`SECNET_ERR_EXISTS`): destination file already exists; never overwritten. Remove/rename it or use a new directory.
- `integrity check failed` (`SECNET_ERR_INTEGRITY`): corrupt transfer or pin mismatch; the partial `.part` is deleted, retry.
- `limit exceeded`: file larger than 1 GiB default (`max_size`) or chunk limit; adjust via API config.
- Invalid filename (path separators, control characters, `.`/`..`) is rejected at sender creation or by receiver.
- `listen` without `--expect-message` does not consume a message frame, so file-only transfers work; add `--expect-message` when a message is sent.

## Discovery
- No peers listed: broadcast may be blocked by VLAN, Wi-Fi client isolation, or firewall; both peers must use the same `--port`. Discovery is IPv4 broadcast only and unauthenticated.

## Relay
- Clients do not pair: room ids must match exactly; when the relay uses `--auth`/`--auth-env`, clients must use the same secret (`--relay-auth`/`--relay-auth-env`). Unpaired halves expire after 30 s.
- `relay connect failed`: relay unreachable or secret missing (exit 2 for missing env var).

## Build
- TLS off: `cmake -S . -B build -DSECNET_WITH_TLS=OFF` (CLI reports `tls: disabled`; TLS options fail).
- SHA-256/HMAC use OpenSSL when available, otherwise the bundled FIPS 180-4 implementation (same outputs).
- Windows cross builds require `-DSECNET_WITH_TLS=OFF` unless an OpenSSL 3 toolchain for the target is provided.
