# Next (highest priority first)

1. Run two-device validation (docs/REAL_WORLD_VALIDATION.md) when a second host is available; use cert SAN containing server IP/name.
2. Validate native Windows runtime (Winsock, TLS-enabled build needs MinGW/OpenSSL 3 or MSVC) and macOS runtime.
3. Decide STUN/ICE/TURN integration only if Securitor requires Internet P2P (evaluate libnice/pjnath/TURN; DECISIONS D-001).
4. Consider async file-transfer API if UI responsiveness/large-file cancellation requires it.
5. Optional: IPv6/multicast discovery; fuzzing; independent security audit.
