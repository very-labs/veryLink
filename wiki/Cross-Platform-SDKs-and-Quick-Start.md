# Cross-Platform SDKs & Quick Start

![One Lean C11 Core, Every Platform](assets/cross-platform-sdks.webp)

Because `libvlink_core` is pure ISO C11 with zero hidden threads and only vendored `monocypher`, every platform binding stays thin, predictable, and easy to integrate.

---

## Platform Bindings Overview

| Platform | Entry Point | Highlights |
|---|---|---|
| **C11 Core & Daemons** | `CMakeLists.txt`, `include/vlink/` | `libvlink_core`, 19 standalone modules, `vlinkd`, `vlink-relay`, `vlink-ctrl`, `vlink-mesh`, `vlink-access` |
| **Apple (SwiftPM)** | `Package.swift`, `bindings/swift/`, `bindings/VeryPassKit/` | `VeryLink` (3-lane channels, `NetworkObserver`, keep-alive) & headless `VeryPass` (dual-key Keychain/vault, local QoS forwarder, `startBest` / `startMultiPath`, C-backed endpoint probe & validators) |
| **Android (JNI / Kotlin)** | `bindings/android/` | `VeryLinkNode`, `VeryLinkLocalForwarder`, `AndroidNetworkObserver`, `AndroidKeyStoreIdentity`, NDK CMake & `build-aar.sh` |
| **C++** | `bindings/cpp/` | `verylink.hpp` and `forwarder.hpp` lightweight wrappers |
| **Browser / Node.js** | `bindings/web/` | Zero-dependency `@verylink/web` ESM SDK (`Noise_XXpsk3`, `WebSocketCarrier`, `WebRtcDataChannelCarrier`, CSRF-hardened Service Worker bridge) |
| **ESP32 / Embedded** | `esp32/` | Low-memory profile (`< 2 MB` RSS) integration |

---

## Build & Verify

### C11 Core, 19 Modules & CTest Suite
```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DVLINK_BUILD_TESTS=ON
cmake --build build --parallel
./build/vlink_unit
ctest --test-dir build --output-on-failure
```

### Full Daemon Build (`vlinkd`, `vlink-relay`, `vlink-access`)
```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DVLINK_BUILD_TESTS=ON -DVLINK_BUILD_NAMED=ON \
  -DVLINK_BUILD_SERVICE=ON -DVLINK_BUILD_DIRECTORY=ON -DVLINK_BUILD_VLINKD=ON
cmake --build build --parallel
```

### Apple SDK (SwiftPM)
```bash
swift test
```

### Browser / Node.js SDK (`@verylink/web`)
```bash
node bindings/web/test.mjs
```

### Python Tools & Gateway Tests
```bash
python3 -m py_compile tools/home/gateway.py tools/gateway/vlink_mcp.py tools/gateway/console.py
python3 -m unittest tests/home_dynamic.py
```

---

## Shared Validation & Probing in C

To prevent subtle security drift between Swift, Android, C++, and CLI tools, shared checks live directly in C11:

- `vlink_service_key_valid()` (`src/service/include/vlink/service.h`) — strict 64-char lowercase hex key check.
- `vlink_ep_is_private_lan_ipv4()` (`modules/relay/include/vlink_relay/endpoint_probe.h`) — RFC 1918 / `127.0.0.1` only; rejects leading zeros, public IPs, and Fake-IP (`198.18.0.0/15`).
- `vlink_ep_is_safe_host()` & `vlink_ep_is_valid_pin()` — strict host and 6-digit PIN checks.
- `vlink_ep_probe_host()` — bounded, untrusted UDP STUN / TCP reachability probe (`trusted == 0` always).

See [GETTING_STARTED.md](../GETTING_STARTED.md) for loopback `vlink_demo` walkthroughs.
