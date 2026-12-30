# veryLink Wiki

![veryLink — One Encrypted Session, Three Semantic Lanes, Zero VPN Conflict](assets/hero-overview.webp)

> **One encrypted session. Three semantic lanes. Pluggable carriers. Zero system VPN conflict.**

`veryLink` is a lightweight, pure user-space C11 transport and access SDK with native Apple (Swift), Android (JNI/Kotlin), C++, Browser/Node.js (`@verylink/web`), and ESP32 support. It embeds directly into applications to provide end-to-end encrypted, multi-path, QoS-aware connectivity **without requiring a system VPN slot, TUN interface, or root privileges**.

---

## Navigation

| Page | Visual Guide | What You Will Learn |
|---|---|---|
| **[Architecture Overview](Architecture.md)** | `architecture-layers.webp` | The 4-layer design, frozen `libvlink_core` ABI, `vlink_carrier_ops` plugin boundary, and all 19 decoupled C11 modules |
| **[Three Lanes & QoS](Three-Lanes-and-QoS.md)** | `three-lanes-qos.webp` | How `Lane C`, `Lane R / T`, and `vlink_stream` eliminate head-of-line blocking with DRR scheduling, dynamic BDP, and dual-port QoS |
| **[Dual-Key Security & Pairing](Dual-Key-Security-and-Pairing.md)** | `dual-key-security.webp` | `Noise_XXpsk3`, Level 1 Data Key vs. Level 3 Admin Root Key, short-code pairing, and pinned identity verification |
| **[Multipath & Handover](Multipath-and-Handover.md)** | `multipath-handover.webp` | Layered Happy Eyeballs race, `Make-Before-Break` path promotion, Wi-Fi ↔ 5G handover, and `vlink_multipath` modes |
| **[Gateway, Relay & Mesh](Gateway-Relay-and-Mesh.md)** | `gateway-relay-mesh.webp` | `vlinkd` named ACL gateway, `vlink-relay` blind standby pool, `vlink-ctrl` / `vlink-mesh` SOCKS5, and zero-downtime hot-swap |
| **[Cross-Platform SDKs & Quick Start](Cross-Platform-SDKs-and-Quick-Start.md)** | `cross-platform-sdks.webp` | Building & embedding on C11, SwiftPM, Android AAR, C++, `@verylink/web`, and ESP32 |

---

## Core Design Principles

1. **Coexist with Existing VPNs**: Pure user-space sockets only — no TUN device, no system proxy override, no root needed.
2. **Lean Core, Pluggable Everything**: `libvlink_core` has zero hidden internal threads (callbacks run strictly inside caller-driven `vlink_poll()`), zero external runtime dependencies beyond vendored `third_party/monocypher`, and supports a `< 2 MB` RSS `low_memory_profile`.
3. **Default-Deny Security**: Unauthenticated peers are rejected by default across C, Swift, Android, and `@verylink/web`. Endpoint probing (`vlink_relay_probe`) is strictly advisory (`trusted == 0`).
4. **C11 as the Single Source of Truth**: Validation rules, STUN probing, path scoring, scheduling, and crypto stay in pure C11 so platform bindings remain thin and consistent.

## Quick Verification Commands

```bash
# C11 core, modules, and CTest suite
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DVLINK_BUILD_TESTS=ON
cmake --build build --parallel
./build/vlink_unit
ctest --test-dir build --output-on-failure

# Browser / Node.js SDK (@verylink/web)
node bindings/web/test.mjs

# Apple SDK (SwiftPM)
swift test
```
