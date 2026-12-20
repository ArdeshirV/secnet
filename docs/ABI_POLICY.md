# ABI and Public API Compatibility Policy (0.1.x)

## Versioning
- Library version: `0.2.21` (`SECNET_VERSION_*` in `secnet/secnet.h`, CMake `project(VERSION)`).
- ABI version: `SECNET_ABI_VERSION` (currently `2`); reported by `secnet_abi_version()`.
- During the unreleased `0.1.x` series no binary compatibility guarantee is made,
  but changes are made deliberately and documented in `CHANGELOG.md`.

## Rules
1. Public function signatures in `include/secnet/secnet.h` are not changed
   silently. Renames/removals require a documented incompatibility note and an
   ABI version decision.
2. Public enum values are never reordered or reinterpreted. New values are
   appended.
3. Public structures are extensible only via the `struct_size` + `abi_version`
   pattern used by `secnet_config_t`, `secnet_tls_config_t`,
   `secnet_file_config_t`, `secnet_discovery_config_t`, `secnet_relay_config_t`.
   Callers must initialize them with the corresponding `*_config_init` function.
   Adding fields at the end is an ABI change: bump `SECNET_ABI_VERSION` and
   update `struct_size` validation accordingly.
4. Opaque handles (`secnet_context_t`, `secnet_connection_t`,
   `secnet_listener_t`, `secnet_operation_t`, `secnet_peer_t`,
   `secnet_session_t`, `secnet_transfer_t`, `secnet_file_transfer_t`,
   `secnet_discovery_t`, `secnet_relay_t`, `secnet_tls_context_t`) may not be
   exposed as implementation structs in public headers.
5. Only symbols declared with `SECNET_API` are exported from the shared
   libraries (hidden visibility on POSIX; explicit dllexport/dllimport on
   Windows). Internal helpers are not part of the ABI.
6. `SECNET_ABI_VERSION` is incremented for any incompatible change to exported
   function signatures, public structure layout, or enum values. Compatible
   additions (new functions, new enum values appended) keep the ABI version.
7. Error codes (`secnet_status_t`) are stable; new codes are appended.
8. Threading contract is part of the API contract (`docs/THREADING.md`):
   single-threaded per Context; callbacks execute synchronously on the caller's
   thread.

## Export policy
- Shared library exports exactly the 70 `SECNET_API` functions declared in
  `include/secnet/secnet.h` (verified with `nm -D` after `-fvisibility=hidden`
  and MinGW DLL export checks).
- Static library contains internal symbols as normal archive members; consumers
  include only `secnet/secnet.h`.

## Version bump checklist
- [ ] Update `SECNET_VERSION_*` macros, CMake `project(VERSION)`, README,
      CHANGELOG, docs version references.
- [ ] Update `SECNET_ABI_VERSION` if any incompatible ABI change.
- [ ] Rebuild static/shared, run CTest (TLS on/off, ASan/UBSan, TSan),
      install + external consumer, and cross-builds.
