# secnet CLI Reference

`secnet` is the installed command-line front end to libsecnet 0.2.16 (public API only).

## Exit codes
- `0` success (including SIGINT/SIGTERM during server loops)
- `1` operation failed (connection, TLS, transfer, discovery, relay)
- `2` usage error (missing/invalid option, invalid numeric value)

## General
- `secnet version` — version, ABI, TLS backend, feature list.
- `secnet interfaces` — Linux IPv4/IPv6 addresses with up/down state.
- `secnet help` / `--help` — usage summary.

## listen
```
secnet listen --port N --cert PEM --key PEM [--bind IP] [--ca PEM]
              [--recv-dir DIR] [--message TEXT] [--seconds N]
              [--relay HOST --relay-port N --room R
               [--relay-auth SECRET | --relay-auth-env VAR]]
              [--expect-message]
```
- Accepts one TLS 1.3 connection (or connects to a relay and waits for its room partner with `--relay`).
- Prints the session state and peer certificate fingerprint (server-auth-only connections show no client fingerprint).
- `--ca PEM` enables mutual TLS (`require_client_cert=1`, client certificates verified against the CA).
- `--recv-dir DIR` receives one file into an existing directory (safe `.part` handling, SHA-256 verified, never overwrites).
- `--expect-message` waits for a framed message and prints `message: ...`.
- `--message TEXT` sends a message after the optional file/message.
- `--seconds N` (1..3600, default 30) bounds accept/operations; SIGINT/SIGTERM exits 0 within ~0.2 s.

## connect
```
secnet connect --host IP --port N --ca PEM [--sni NAME] [--pin HEX64]
               [--message TEXT] [--send-file PATH] [--seconds N]
               [--relay HOST --relay-port N --room R
                [--relay-auth SECRET | --relay-auth-env VAR]]
               [--expect-message]
```
- Establishes TCP + TLS 1.3, verifying the server certificate against `--ca` and hostname/IP (or `--sni`).
- `--pin HEX64` requires the peer leaf SHA-256 fingerprint to match (mismatch fails the handshake).
- `--message` sends a framed message; `--send-file` sends one file (SHA-256 printed on completion).
- `--expect-message` waits for and prints one reply message.
- With `--relay`, connects through the relay and pairs with a `listen --relay` peer in the same room.

## discover
```
secnet discover --peer-id ID [--port N] [--service-port N] [--seconds N]
```
Advertises and prints `peer <id> <ip>:<port>` entries discovered via IPv4 UDP broadcast (SNPD). Discovery is not authentication; connect with TLS afterwards.

## relay
```
secnet relay --port N [--bind IP] [--auth SECRET | --auth-env VAR] [--seconds N]
```
Opaque pairing relay: two clients with the same room are paired and bytes forwarded unchanged (TLS stays end-to-end). With `--auth`/`--auth-env`, clients must use the matching `--relay-auth`/`--relay-auth-env` (HMAC-SHA256 `SNRA` handshake); legacy unauthenticated rooms are accepted only when no secret is configured.

## Secret hygiene
Prefer `--auth-env VAR` / `--relay-auth-env VAR` so the secret is not visible in process listings; the CLI never prints secrets. Environment variables can still be inspected by same-user processes; treat them as a convenience, not full secret management.

## Examples
Direct TLS with file + message (two shells):
```sh
secnet listen --port 47700 --cert server.pem --key server.key --recv-dir /tmp/recv --expect-message --seconds 30
secnet connect --host 127.0.0.1 --port 47700 --ca ca.pem --sni localhost --message hello --send-file data.bin
```
Authenticated relay path:
```sh
SECNET_KEY=s3cret secnet relay --port 47900 --auth-env SECNET_KEY --seconds 60
SECNET_KEY=s3cret secnet listen --relay 127.0.0.1 --relay-port 47900 --room r1 --relay-auth-env SECNET_KEY --cert server.pem --key server.key --expect-message --seconds 20
SECNET_KEY=s3cret secnet connect --relay 127.0.0.1 --relay-port 47900 --room r1 --relay-auth-env SECNET_KEY --ca ca.pem --sni localhost --message hi --seconds 20
```
