# Security

## Current scope (0.1.0)
No network I/O or cryptography exists yet. The library only manages configuration, context lifecycle, and callbacks.

## Responsibilities
- Transport security (planned): TLS 1.3 via a mature library, with certificate verification enabled by default. Verification must never be disabled to make a test pass.
- Peer authentication: discovered peers are not trusted. Applications are responsible for identity verification and trust decisions through the documented authentication boundary.
- Content encryption: belongs to applications and the separate `libbenc` project. `libsecnet` will not implement application-level content encryption or custom cryptographic primitives.

## Reporting
Report suspected vulnerabilities privately to the repository maintainers; do not open public issues with exploit data.

## Limitations
No security audit has been performed. Do not claim cryptographic assurance beyond what tests and review evidence in `.circular/TESTS.md` supports.
