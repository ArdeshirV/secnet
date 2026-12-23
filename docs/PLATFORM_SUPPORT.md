# Platform Support

Status of libsecnet 1.1.8 per platform. No platform is claimed
supported beyond the evidence recorded here.

| Platform | Configured | Built | Tested | Functionally Verified | Notes |
|---|---|---|---|---|---|
| Linux x86_64 | YES | YES | YES | YES | Primary development platform. GCC 15.2.0, CMake 4.2.3, OpenSSL 3.5.5. CTest 31/31 (main, ASan/UBSan, TSan), TLS-off 14/14, TLS-off pure-C hash 14/14; install + C/C++ consumer verified. |
| Linux aarch64 | YES (cross) | YES (cross, TLS off, pure-C hash) | NO | NOT VERIFIED | Cross-compiled with `aarch64-linux-gnu-gcc`; no runtime execution. Cross builds default `SECNET_HASH_USE_OPENSSL=OFF` so the host OpenSSL cannot leak into the target. |
| Windows x86_64 (MinGW) | YES (cross) | YES (cross, TLS off) | YES (Wine, one test) | PARTIAL | Cross-compiled with `x86_64-w64-mingw32-gcc` via CMake toolchain; `ws2_32` linked on library targets. OpenSSL 3 for MinGW not available on build host, so TLS build is NOT VERIFIED. `secnet_file_win_publish_tests.exe` (Windows filesystem publication security) passes under Wine (`wine build-mingw/secnet_file_win_publish_tests.exe`); Wine hides symlink reparse attributes, so symlink/junction enforcement is conditionally skipped there and must be re-run on native Windows. No other Windows runtime execution. |
| macOS | YES (native CI) | YES | YES (CTest) | PARTIAL | Native `macos-latest` CI: TLS-on (Homebrew OpenSSL 3) 31/31 CTest; TLS-off pure-C hash build/tests. Loopback interface detection uses `getifaddrs` (`lo0`), `_DARWIN_C_SOURCE` for test `mkdtemp`/`fork`, `SO_REUSEPORT` same-port limitation documented. Physical macOS device/LAN not validated. |
| Android | NDK CI cross-build (arm64-v8a) + emulator x86_64 | arm64-v8a and x86_64 (TLS off and TLS 1.3 with OpenSSL 3 static) | PASS x86_64 emulator (Android 13, API 33) TLS 1.3 + async file transfer self-check | PARTIAL RUNTIME VERIFIED (emulator) | CI `android-ndk` cross-builds arm64-v8a `libsecnet.so` + `examples/android` (TLS off). Local x86_64 emulator run (`sdk_gphone64_x86_64`, AVD `secnet_api33`): NDK 30 build, OpenSSL 3.5.5 static cross-built for android-x86_64, `secnet_android_check` -> `libsecnet Android self-check OK (version 1.1.8, abi 2)`, exit 0. Exercises IPv4 + IPv6 TCP messaging, IPv4 SNPD discovery over loopback, TLS 1.3 handshake with chain/hostname verification and server fingerprint, async file transfer (4 KiB, pause/resume) with SHA-256 match and publication. Finding fixed in 1.1.9: Android SELinux denies `linkat(2)` (`EACCES`) in app/tmp dirs, so POSIX publication now falls back to `renameat2(RENAME_NOREPLACE)` on Linux/Android. Not exercised: physical device, arm64 runtime, multicast discovery without loopback, scoped-storage app sandbox paths, background/process-death behavior, Java/JNI integration. |
| iOS | NO | NO | NO | BLOCKED (no SDK) | Inspected `$HOME/Documents/Apps/Apple`: osxcross contains macOS SDKs (`MacOSX10.13/15.1/16.1`), no `iPhoneOS*.sdk` or `iPhoneSimulator*.sdk`; no Xcode. iOS cross-build/simulator cannot be performed on this host. No CMake iOS build; no simulator or device validation. Integration requirements: CMake/Xcode target using BSD sockets (Network.framework not required), `NSLocalNetworkUsageDescription` + `NSBonjourServices` for local network/multicast (e.g. `ff02::1`), OpenSSL 3 for Apple built/provided by the app (not bundled), app-sandbox `Documents`/`tmp` paths for file transfer, no reliance on background sockets (iOS suspends apps). Background execution, multicast permissions and sandbox behavior remain open platform work. |

## Platform behavior notes
- macOS/BSD: two discovery instances bound to the same UDP port use
  `SO_REUSEPORT`; loopback broadcast/unicast is load-balanced by the kernel, so
  same-host dual-instance discovery is not guaranteed (single receiver + raw
  packet tests cover discovery delivery). Linux delivers to all bound sockets.
- macOS: `interfaces` CLI listing uses POSIX `getifaddrs` (no Linux-only gate).

## Portability notes
- `src/transport/socket_posix.c` is POSIX-only (`poll`, `fcntl`, `getaddrinfo`), expected to work on Linux/macOS/BSD. SIGPIPE is suppressed via `MSG_NOSIGNAL` when available, otherwise `SO_NOSIGPIPE` on sockets created by the socket layer.
- `src/transport/socket_windows.c` implements the Winsock layer (non-blocking `select`, Winsock startup/cleanup, UDP helpers). It compiles and links under MinGW cross-compilation; runtime behavior is NOT TESTED.
- `src/core/file.c` Windows path uses `CreateFileW`/`GetFinalPathNameByHandleW`/`SetFileInformationByHandle` (reparse-point rejection, handle-based containment, atomic no-overwrite rename) and `_fseeki64`/`_ftelli64`; compiled under MinGW and the publication helpers run under Wine; full network file transfer on Windows is NOT runtime-tested.
- `src/transport/tls.c` uses OpenSSL 3 API; cross-platform if OpenSSL 3 is available for the target.
- No threading primitives are used; the library contract is single-threaded per Context (tests use processes, not threads).

## How to verify on a new platform
```sh
cmake -S . -B build && cmake --build build
ctest --test-dir build --output-on-failure
```
TLS-off build: add `-DSECNET_WITH_TLS=OFF`. Sanitizer build: add `-DSECNET_ENABLE_SANITIZERS=ON` (GCC/Clang).
