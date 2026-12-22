# Performance and Resource Baseline (1.1.3+)

Measured on the single Linux x86_64 development host (loopback, TLS 1.3 via
OpenSSL 3.5.5, GCC 15.2.0, -O2 default CMake Release-less build). Numbers are
indicative baselines, not guarantees; re-measure with `ctest`/tools on the
target platform.

| Workload | Test | Result |
|---|---|---|
| 16 MiB async file transfer (64 KiB chunks, TLS loopback) | `file_async_large_tests` | 0.209 s wall (~80 MiB/s), byte-equal, SHA-256 verified; bounded memory (one chunk buffer + one frame) |
| Mixed reliability suite (3 concurrent contexts; repeated 1 KiB/20 KiB/64 KiB/1 MiB/4 MiB async transfers; slow receiver; permission failure) | `reliability_tests` | 1.14 s wall, 8.6 MiB peak RSS |
| Codec/parser bounded fuzz sweep (20k frames, 20k filenames, 5k hex) | `fuzz_bounded_tests` | < 0.1 s |
| libFuzzer frame parser 60 s | CI fuzz job | 70.4M executions, ~965 MiB peak RSS (sanitizer/fuzzer overhead) |
| libFuzzer file parser 60 s | CI fuzz job | 57.3M executions, ~448 MiB peak RSS |

## Design points affecting performance
- File-path memory is bounded by `chunk_size` (default 64 KiB, max 1 MiB) plus
  one frame header; no full-file buffering.
- Async sender hashes the whole file in CREATED before META (one extra pass),
  then sends chunks one per poll.
- Relay buffers 64 KiB per half, max `max_pairs` halves (default 16), with
  non-blocking backpressure; receiver polling pace controls throughput.
- Discovery processes at most one datagram per poll and sends at most one
  announcement per interval.

No optimisation changes were made in this cycle; the numbers above are baseline
measurements only.
