# ABI and Public API Compatibility Policy (1.0.0)

## Versioning
- Library version: `1.0.0` (`SECNET_VERSION_*` in `secnet/secnet.h`, CMake `project(VERSION)`).
- ABI version: `SECNET_ABI_VERSION` (currently `2`); reported by `secnet_abi_version()`.
- v1.0.0 preserves ABI version 2 (no incompatible changes were needed since
  the `0.3.x` series). All additions in the v1.0.0 cycle were internal or test
  code; the public API surface remains the 77 `SECNET_API` functions.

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
- Shared library exports exactly the 77 `SECNET_API` functions declared in
  `include/secnet/secnet.h` (verified with `nm -D` after `-fvisibility=hidden`
  and MinGW DLL export checks).
- Static library contains internal symbols as normal archive members; consumers
  include only `secnet/secnet.h`.
- v1.0.0 verification: `grep -c SECNET_API include/secnet/secnet.h` = 77
  declarations; `nm -D --defined-only libsecnet.so.1.0.0` exports exactly those
  77 names (no extras, no missing). External C consumer
  (`examples/consumer/`, TLS end-to-end) and external C++
  consumer (`examples/consumer_cpp/`) both run against the installed package
  via `find_package(secnet CONFIG REQUIRED)` and via direct
  header+shared/static links.

## Version bump checklist
- [ ] Update `SECNET_VERSION_*` macros, CMake `project(VERSION)`, README,
      CHANGELOG, docs version references.
- [ ] Update `SECNET_ABI_VERSION` if any incompatible ABI change.
- [ ] Rebuild static/shared, run CTest (TLS on/off, ASan/UBSan, TSan),
      install + external consumer, and cross-builds.
