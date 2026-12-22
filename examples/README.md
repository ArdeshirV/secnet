# libsecnet examples

All examples use only the public header `secnet/secnet.h` and link against the
installed library via `find_package(secnet)` / `secnet::secnet`.

## External consumer (`examples/consumer/`)

End-to-end TLS 1.3 transfer between a forked sender and a receiver process:

```sh
cmake -S . -B build && cmake --build build
cmake --install build --prefix /tmp/secnet-install
cmake -S examples/consumer -B /tmp/consumer-build -DCMAKE_PREFIX_PATH=/tmp/secnet-install
cmake --build /tmp/consumer-build
/tmp/consumer-build/secnet_consumer build/test-certs
```

## External C++ consumer (`examples/consumer_cpp/`)

Compile-only/ABI smoke test using C++17 and the installed package:

```sh
cmake -S examples/consumer_cpp -B /tmp/consumer-cpp-build -DCMAKE_PREFIX_PATH=/tmp/secnet-install
cmake --build /tmp/consumer-cpp-build
/tmp/consumer-cpp-build/secnet_consumer_cpp
```

## Feature examples (`examples/features/`)

Single binary exercising TCP messaging, LAN discovery, blocking file transfer and
async file transfer with pause/resume (TLS 1.3 over loopback):

```sh
cmake --install build --prefix /tmp/secnet-install
cmake -S examples/features -B /tmp/features-build -DCMAKE_PREFIX_PATH=/tmp/secnet-install
cmake --build /tmp/features-build
/tmp/features-build/secnet_features build/test-certs
```

Expected output:
```
example: TCP messaging OK
example: IPv4 discovery OK
example: blocking file transfer OK
example: async file transfer OK
examples OK
```

## Android NDK example (`examples/android/`)

Minimal Android integration (`secnet_android` static lib + optional
`secnet_android_check` console self-check for `adb shell`). Build with the NDK
toolchain:

```sh
cmake -S examples/android -B build-android-app \
  -DCMAKE_TOOLCHAIN_FILE=$ANDROID_NDK/build/cmake/android.toolchain.cmake \
  -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-24 \
  -DSECNET_SOURCE_DIR=<secnet checkout> -DSECNET_WITH_TLS=OFF
cmake --build build-android-app -j
```

The example validates the library ABI and TCP messaging; TLS 1.3 and file
transfer on Android require an OpenSSL 3 build for Android (not cross-built in
this repo). See `docs/PLATFORM_SUPPORT.md` for permissions, multicast locks,
scoped storage and background limitations.

## API walkthrough

Create a context:

```c
secnet_config_t cfg;
secnet_context_t *ctx = NULL;
secnet_config_init(&cfg);
secnet_create(&cfg, &ctx);
secnet_start(ctx);
```

Configure TLS (client):

```c
secnet_tls_config_t tc;
secnet_tls_context_t *cctx = NULL;
secnet_tls_config_init(&tc);
tc.mode = SECNET_TLS_CLIENT;
tc.ca_file = "ca.pem";
/* optional mTLS: tc.cert_file / tc.key_file; optional pin: tc.pinned_fingerprint */
secnet_tls_context_create(&tc, &cctx);
```

Start a listener and accept:

```c
secnet_endpoint_t ep = { "127.0.0.1", 9000 };
secnet_listener_t *l = NULL;
secnet_connection_t *server = NULL;
secnet_listen(ctx, &ep, 8, &l);
secnet_listener_accept(l, 2000, &server);
```

Connect out:

```c
secnet_connection_t *client = NULL;
secnet_connect(ctx, &ep, 2000, &client);
```

Establish a session (both sides):

```c
secnet_peer_t *peer = NULL;
secnet_session_t *session = NULL;
secnet_operation_t *op = NULL;
secnet_peer_create(ctx, &ep, &peer);
secnet_peer_set_connection(peer, client);
secnet_peer_set_tls_context(peer, cctx);
secnet_session_create(ctx, peer, &session);
secnet_session_establish(session, 2000, on_io, ud, &op);
/* drive handshake: */
while (secnet_session_get_state(session) != (secnet_status_t)SECNET_SESSION_ESTABLISHED) {
    secnet_context_poll(ctx, 10);
}
```

Send/receive raw data or framed data:

```c
size_t n = 0;
secnet_connection_send(client, "hello", 5, 2000, &n);
secnet_connection_recv(server, buf, sizeof(buf), 2000, &n);
```

Generic transfer (sender waits for per-chunk ACK, so run receiver concurrently):

```c
secnet_transfer_t *tx = NULL;
secnet_transfer_create(ctx, session, SECNET_XFER_SENDER, total, 256, NULL, NULL, &tx);
secnet_transfer_send(tx, data, len, 2000, &sent);
```

File transfer (sender path, receiver directory):

```c
secnet_file_config_t fc;
secnet_file_transfer_t *ft = NULL;
secnet_file_config_init(&fc);
fc.role = SECNET_FILE_RECEIVER;
fc.path = "/tmp/destination-dir";
secnet_file_create(ctx, session, &fc, &ft);
secnet_file_run(ft);
```

Cancel an async operation:

```c
secnet_operation_cancel(op);
```

Graceful shutdown:

```c
secnet_connection_shutdown_tls(client, 2000, on_io, ud, &op);
secnet_session_destroy(session);
secnet_connection_close(client);
secnet_peer_destroy(peer);
secnet_listener_close(l);
secnet_tls_context_destroy(cctx);
secnet_destroy(ctx);
```
