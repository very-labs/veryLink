# Getting Started

**English** | [简体中文](GETTING_STARTED.zh-CN.md)

This guide walks through building `veryLink`, running a local end-to-end encrypted session, and exercising the `@verylink/web`, Swift, and Android SDKs.

## Prerequisites

- **C11 Core & Daemons**: CMake 3.16+, Ninja (or Make), Clang/GCC with C11 support, Python 3 (for gateway/integration tests).
- **Apple SDK**: Swift 5.9+ (macOS 14+ / iOS 17+).
- **Browser / Node.js SDK**: Node.js 18+ (zero external npm dependencies).
- **Android SDK**: Android NDK (via `ANDROID_NDK_HOME`).

## 1. Build & Run Regression Tests

```bash
git clone https://github.com/very-labs/veryLink.git
cd veryLink
cmake -S . -B build -G Ninja -DVLINK_BUILD_TESTS=ON
cmake --build build
./build/vlink_unit
ctest --test-dir build --output-on-failure
```

This builds `libvlink_core`, all 18 decoupled C11 static module libraries, `vlink-ctrl`, `vlink-mesh`, `vlink_demo`, and runs the full CTest suite.

To also build `vlinkd`, `vlink-relay`, and `vlink-access`, enable the gateway/relay options:

```bash
cmake -S . -B build -G Ninja -DVLINK_BUILD_TESTS=ON \
  -DVLINK_BUILD_NAMED=ON -DVLINK_BUILD_SERVICE=ON \
  -DVLINK_BUILD_DIRECTORY=ON -DVLINK_BUILD_VLINKD=ON
cmake --build build
```

## 2. Try an End-to-End Encrypted Loopback Session (`vlink_demo`)

In terminal 1, start a server node exposing a local HTTP service (or echo-only):

```bash
./build/vlink_demo serve --port 24800 --identity /tmp/vlink-serve --name demo-srv
```

It prints a one-time pairing text (`PAIRTEXT ...`). In terminal 2, join with that pairing text:

```bash
./build/vlink_demo join "<PAIRTEXT>" --host 127.0.0.1 --echo 5
```

To benchmark multiplexed bulk transfer (e.g., 10 MB) over the same encrypted session:

```bash
./build/vlink_demo join "<PAIRTEXT>" --host 127.0.0.1 --bench 10485760
```

To forward a local TCP port to a named service exposed by the server (`--service web=127.0.0.1:8080`):

```bash
# Terminal 1
./build/vlink_demo serve --port 24800 --identity /tmp/vlink-serve --service web=127.0.0.1:8080

# Terminal 2
./build/vlink_demo join "<PAIRTEXT>" --host 127.0.0.1 --listen 127.0.0.1:18080=web
curl http://127.0.0.1:18080/
```

## 3. Core C11 Integration Model

`veryLink` is single-owner, caller-driven (no hidden internal threads in `libvlink_core`):

- All callbacks fire exclusively inside `vlink_poll()`.
- Time and randomness can be injected (`vlink_now_fn`, `vlink_rng_fn`) for deterministic unit testing and simulation.
- Public headers live under `include/vlink/` (core SDK) and `modules/<name>/include/` (standalone optional modules).
- Never close a node or recursively call `vlink_poll()` from inside a callback.

## 4. Browser / Node.js SDK (`@verylink/web`)

Run the zero-dependency crypto + Noise XXpsk3 + Service Worker bridge tests:

```bash
node bindings/web/test.mjs
```

Minimal session setup:

```js
import { VeryLinkWebSession } from './bindings/web/verylink-web.mjs';

const session = new VeryLinkWebSession({
  carrier,               // WebSocketCarrier or WebRtcDataChannelCarrier
  initiator: true,
  staticPriv,            // 32-byte X25519 private key
  psk,                   // 32-byte pre-shared key
  expectedPeerPubHex,    // pinned remote static public key (hex)
});

session.onMessage(({ lane, msgType, payload }) => {
  // Handle decrypted messages
});

await session.connect();
```

## 5. Apple SDK (SwiftPM)

Run unit tests or build iOS Simulator targets:

```bash
swift test
xcodebuild -scheme VeryLink -destination 'generic/platform=iOS Simulator' CODE_SIGN_ALLOWED=NO build
xcodebuild -scheme VeryPass -destination 'generic/platform=iOS Simulator' CODE_SIGN_ALLOWED=NO build
```

Products exported by `Package.swift`:
- `VeryLink`: core session, 3-lane channels, `NetworkObserver`, keep-alive, and extensions.
- `VeryPass`: headless identity vault, ACL/admin client, local QoS forwarder, `startBest`, and `startDualPath`.

## 6. Android SDK (JNI / Kotlin)

```bash
export ANDROID_NDK_HOME=/path/to/android-ndk
./bindings/android/build-aar.sh
```

## Next Steps

- Explore concrete deployment patterns in [USE_CASES.md](USE_CASES.md).
- Review licensing and attribution in [LICENSE](LICENSE) and [NOTICE](NOTICE).
