# Backlog (permanent problem inventory)

Status: OPEN / INVESTIGATING / PLANNED / IMPLEMENTING / BLOCKED / FIXED / VERIFIED / DEFERRED

| ID | Title | Sev | Status | Evidence/Notes |
|---|---|---|---|---|
| X-01 | SIGPIPE kills process when peer disappears during TLS write | P0 | VERIFIED | Fixed in 0.1.1 (per-thread SIGPIPE guard); sigpipe_tests + netcheck interruption |
| X-02 | File publish check-then-rename race | P1 | VERIFIED | Fixed 0.1.1: POSIX link()+unlink (EEXIST -> SECNET_ERR_EXISTS) |
| X-03 | peer_destroy frees session referenced by transfer | P1 | VERIFIED | Fixed 0.1.1 + regression assert in transfer_tests |
| X-04 | No final-file integrity verification | P1 | VERIFIED | Fixed 0.2.0: SHA-256 in FIN, pin, info.sha256; pin-mismatch test |
| X-05 | Relay room pairing unauthenticated | P1 | VERIFIED | Fixed 0.2.0: auth_secret + SNRA HMAC-SHA256; wrong-secret test |
| X-06 | No reference executable application | P1 | VERIFIED | Fixed 0.2.0: `secnet` CLI (version/interfaces/listen/connect/discover/relay), installed |
| X-07 | No public messaging API | P2 | VERIFIED | Fixed 0.2.0: send/recv_message (flag 0x10) + tests |
| X-08 | SHA-256 unavailable without OpenSSL (MinGW/TLS-off) | P2 | VERIFIED | Fixed 0.2.0: pure-C FIPS 180-4 fallback, vectors verified; cross-builds PASS |
| X-09 | Two independent physical devices not validated | P2 | BLOCKED | No second host available; procedure in docs/REAL_WORLD_VALIDATION.md |
| X-10 | Windows/macOS/Android/iOS runtime not validated | P2 | BLOCKED | Cross-built MinGW/aarch64 TLS-off; no runtime hosts |
| X-11 | STUN/ICE/TURN not implemented | P2 | DEFERRED | Needs external mature library/infrastructure; DECISIONS D-001 |
| X-12 | Async file transfer API missing (blocking only) | P3 | DEFERRED | Re-open when UI responsiveness/large transfer cancellation requires; trigger in RELEASE_CHECKLIST |
| X-13 | IPv6 discovery not implemented | P3 | DEFERRED | IPv4 broadcast only; document if needed |
| X-14 | No fuzzing / independent security audit | P2 | DEFERRED | Static analysis (GCC -fanalyzer, clang-tidy) and ASan/TSan clean; audit not performed |
| X-15 | Discovery announcements unauthenticated | P2 | ACCEPTED/DOCUMENTED | By design; discovery is not authentication; TLS session still required |
| X-16 | Slow-peer DoS bounded by timeouts | P3 | DOCUMENTED | Limits: connections/queue/frame/transfer/file/relay/discovery caps |

| X-17 | poll wait set capped at 64 even when max_connections > 64 | P1 | VERIFIED | Fixed: dynamic wait set sized to max_connections (cap 4096) |
| X-18 | Integrity failure left corrupt .part resumable | P1 | VERIFIED | Fixed: .part removed on integrity failure; asserted in file_tests |
| X-19 | HMAC fallback rejected keys > 64 bytes (OpenSSL accepts) | P2 | VERIFIED | Fixed: RFC 2104 key hashing; vector verified |

| X-20 | CLI listen consumed message frame on file-only transfers | P1 | VERIFIED | Fixed: --expect-message opt-in; 8 MiB file-only transfer PASS |

| X-21 | Idle unpaired relay halves could exhaust max_pairs | P2 | VERIFIED | Fixed: 30 s expiry for unpaired halves; relay tests pass |
| X-22 | Documentation not installed | P3 | VERIFIED | Fixed: docs installed into share/doc/secnet |

| X-23 | wait_any pollfd capped at 64 sockets | P1 | VERIFIED | Fixed: dynamic pollfd/WSAPOLLFD array up to 4096 |

| X-24 | CLI numeric options accepted garbage/out-of-range via atoi | P2 | VERIFIED | Fixed: strict strtol parsing; invalid -> exit 2 |
| X-25 | File hash pre-pass ignored read errors | P2 | VERIFIED | Fixed: ferror() -> SECNET_ERR_IO |

| X-26 | File receive followed symlinked .part / TOCTOU on destination | P1 | VERIFIED | Fixed: openat(O_NOFOLLOW)/fstatat/linkat on POSIX; symlink attack test PASS |

| X-27 | CLI relay secret cli argument visible in process list | P2 | VERIFIED | Fixed: --auth-env/--relay-auth-env environment options; verified no log leak |

| X-28 | Desynchronised frame stream did not mark connection failed | P1 | VERIFIED | Fixed: recv_frame fail-closed on bad header/limit/partial timeout; frame_errors_tests PASS |

| X-29 | CLI listen blocked full timeout ignoring SIGINT/SIGTERM | P2 | VERIFIED | Fixed: 200 ms accept slices + g_stop; SIGINT test PASS |

| X-30 | Multiple concurrent transfers on one session interleaved frames | P1 | VERIFIED | Fixed: one active transfer/file transfer per session; second create -> INVALID_STATE; test PASS |

| X-31 | Session remained ESTABLISHED after peer connection closed | P1 | VERIFIED | Fixed: connection_close transitions sessions to CLOSED; session_close_tests PASS |

| X-32 | Failed/cancelled file transfer could be re-run on an indeterminate session | P2 | VERIFIED | Fixed: secnet_file_run rejects completed/failed/cancelled; tests PASS |

| X-33 | Transfer stayed IDLE/SENDING after connection/session loss | P2 | VERIFIED | Fixed: send/recv mark FAILED when session not ESTABLISHED; test PASS |

| X-34 | file_run left descriptor non-terminal when connection/session lost; cancel allowed on completed transfers | P2 | VERIFIED | Fixed: file_run sets failed; cancel rejects completed/failed, idempotent; tests PASS |

| X-35 | secnet_relay_poll ignored zero/bounded timeout while traffic flowed | P1 | VERIFIED | Fixed: dead-line/zero-timeout exit after each work pass; relay_tests PASS |

| X-36 | Operation callback invoked after op free; cancel from callback = UAF (P0) | P0 | VERIFIED | Fixed: callbacks run before free; op_cancel_tests + ASan reproducer PASS |
| X-37 | Relay handshake malformed-input coverage | P1 | VERIFIED | Fixed: bad magic/room/tag/truncation/garbage tests PASS; valid pair unaffected |

| X-38 | File progress callback destroy could UAF (transfer had guard, file didn't) | P1 | VERIFIED | Fixed: in_callback guard; reentrancy_tests PASS |
| X-39 | Relay handshake fuzz-style coverage | P2 | VERIFIED | Fixed: 60 deterministic pseudo-random handshakes+malformed cases PASS |

| X-40 | Fuzz-style parser coverage for discovery/frame input | P2 | VERIFIED | Fixed: 200 random discovery datagrams + 40 random frames under ASan clean |

| X-41 | IPv6 discovery deferred | P1 | VERIFIED | Fixed: dual-stack IPv6 UDP + loopback/multicast announce; IPv6 loopback test PASS (real-interface IPv6 remains env-dependent) |
| X-42 | Async file-transfer API deferred | P1 | VERIFIED | Fixed: secnet_file_*_async API; TLS loopback test with pause/resume PASS |
