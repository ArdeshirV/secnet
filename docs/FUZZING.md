# Fuzzing and Robustness Record (libsecnet)

## Targets
| Target | Type | Scope |
|---|---|---|
| `fuzz_bounded_tests` (`tests/unit/test_fuzz_bounded.c`) | CTest, all platforms, every run | 20,000 frame decode/re-encode inputs, 20,000 random filename validations + exhaustive 256-byte-value windows, 5,000 SHA-256 hex decoders, 20,000 STUN response parser inputs, status-string lookups. |
| `secnet_fuzz_frame` (`tests/fuzz/fuzz_frame.c`) | Clang libFuzzer, `-DSECNET_BUILD_FUZZ=ON` | `secnet_frame_decode` on arbitrary bytes (<= 1024), re-encode of accepted headers with small buffers, status string. |
| `secnet_fuzz_file_parse` (`tests/fuzz/fuzz_file_parse.c`) | Clang libFuzzer, `-DSECNET_BUILD_FUZZ=ON` | `secnet_file_filename_safe` on arbitrary bytes and `secnet_file_hex64_to_bytes` on 64-byte inputs. |
| `secnet_fuzz_stun` (`tests/fuzz/fuzz_stun.c`) | Clang libFuzzer, `-DSECNET_BUILD_FUZZ=ON` | `secnet_stun_parse_response` on arbitrary bytes (<= 2048) with fixed and NULL transaction IDs; covers header/attribute/padding bounds and address decoding. |

Network/protocol state machines (META/RESUME/DATA/FIN/ERR, discovery, relay) are
covered by deterministic scenario tests (`file_async_failures_tests`,
`file_limits_tests`, `discovery_tests`, `relay_tests`, `fuzz_bounded_tests`)
rather than in-process libFuzzer, because each scenario needs a TLS peer; an
in-process socket/file fuzzer is a recommended future enhancement.

## CI execution evidence (run 50956962828, 2026-12-22)
- `secnet_fuzz_frame -max_total_time=60 -seed=1`: 70,396,365 executions, 5
  edges / 5 features, coverage 4 corpus entries (1042 B), 0 crashes, 0 sanitizer
  findings, peak RSS ~965 MB.
- `secnet_fuzz_file_parse -max_total_time=60 -seed=1`: 57,272,529 executions,
  7 edges / 7 features, corpus 3 entries (366 B), 0 crashes, 0 sanitizer
  findings, peak RSS ~448 MB.
- Sanitizer flags in CI: `-fsanitize=fuzzer,address,undefined -g -O1`.
- Normal CTest runs `fuzz_bounded_tests` (also under ASan/UBSan and TSan).

## Discovered defects and regression tests
No crashes were found by the libFuzzer campaigns. Defects found by manual
review/scenario tests in this cycle:
- `secnet_tls_conn_attach`: client `server_name` validation used
  `memchr(name, '\0', 255)`, reading up to 255 bytes past short strings; fixed
  with `strlen(name) >= 256`. Covered indirectly by TLS tests.
- Relay backpressure test partial-send accounting (test defect); blocking
  receiver META length parity; blocking sender cancel at final chunk;
  Windows listener `SO_EXCLUSIVEADDRUSE`; async META/FIN failure handling
  (`file_async_failures_tests`).
- Windows temp-dir collision in `portable_integration` (test defect).

## Longer runs (manual, optional)
```sh
cmake -S . -B build-fuzz -DCMAKE_C_COMPILER=clang -DSECNET_BUILD_FUZZ=ON \
      -DSECNET_WITH_TLS=OFF -DSECNET_BUILD_TESTS=OFF
cmake --build build-fuzz -j
./build-fuzz/secnet_fuzz_frame -max_total_time=3600 -seed=1 corpus_frame/
./build-fuzz/secnet_fuzz_file_parse -max_total_time=3600 -seed=1 corpus_file/
```
No independent security audit has been performed; the bounded campaigns above
are not a substitute for one.
