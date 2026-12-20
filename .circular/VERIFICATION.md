# Verification Summary (0.2.25)

| Config | Result |
|---|---|
| Main Linux x86_64 (GCC 15, -Werror) | CTest 19/19 PASS |
| ASan/UBSan | CTest 19/19 PASS |
| TSan | CTest 19/19 PASS |
| TLS-off (`-DSECNET_WITH_TLS=OFF`) | CTest 6/6 PASS |
| Release / Debug | CTest 19/19 each PASS |
| Install + external consumer | PASS ("external consumer TLS transfer OK") |
| CLI smoke (TLS listen/connect, message, file SHA-256, discovery, relay auth) | PASS |
| MinGW Windows x86_64 cross (TLS off, no tests) | BUILT (`libsecnet.a`, `secnet.exe`); runtime NOT TESTED |
| aarch64 Linux cross (TLS off, no tests) | BUILT (`libsecnet.a`, `secnet`); runtime NOT TESTED |
| Public symbols | 70 exported SECNET_API functions (Linux shared lib) |
| Static analysis | GCC -fanalyzer clean; clang-tidy no high-signal |
| Two physical devices | NOT TESTED (no second host); procedure documented |
