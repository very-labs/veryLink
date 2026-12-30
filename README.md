# veryLink

**English** | [简体中文](README.zh-CN.md) | [Docs](https://very-labs.github.io/veryLink-docs/) | [very-labs/veryLink](https://github.com/very-labs/veryLink)

> **One encrypted session. Three semantic lanes. Pluggable carriers. Zero system VPN conflict.**

`veryLink` is a lightweight, user-space C11 transport and access SDK with native Apple (Swift), C++, Android (JNI/Kotlin), and Browser/Node.js (`@verylink/web`) bindings. It embeds directly into client and server applications to provide end-to-end encrypted, multi-path, QoS-aware connectivity across same-host IPC, LAN, near-field links, direct IPv6/UDP, self-hosted relays, and federated userspace meshes — **without requiring a system VPN slot, TUN interface, or root privileges**.

---

## Key Capabilities

- **Zero System VPN Conflict & Tiny Footprint**: Runs strictly in user space alongside existing system proxies or VPNs. Supports an explicit `low_memory_profile` (`< 2 MB` RSS budget) for tightly constrained sandboxed processes.
- **End-to-End Authenticated Encryption**: Built on `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2b` (Monocypher) with pinned X25519 identities, QR / SAS / 160-bit group-token pairing, 6-digit / Base32 ephemeral short codes (`vlink_shortcode`, rate-limited & burn-on-failure), and forward-compatible `VLCAPS` capability negotiation.
- **Three Semantic Lanes in One Session**:
  - **`Lane C` (Control)**: Reliable, ordered control messages & RPC, with a pluggable upper-layer protocol extension registry (`vlink_ext`).
  - **`Lane R / T` (Real-Time / Telemetry)**: Unreliable low-latency datagrams (`3×` scheduler weight, `coalesceKey` newest-wins replacement, `ttlMS` expiration) for voice, pointer motion, telemetry, and allowlisted UDP port forwarding (`vlink_udp_fwd`).
  - **`vlink_stream` (Multiplexed Streams)**: `varint`-addressed multiplexed byte streams (`64+` slots), QUIC-style RTT-gated dynamic BDP auto-tuning (`64 KiB → 2 MiB`, hard `16 MiB` per-connection RAM cap), bidirectional DRR priority (`CHAN_PRIO` weights `1..8`), and instant cancellation (`CHAN_ABORT`).
- **Congestion Control & Multipath Bonding**:
  - Modular **BBRv2** (`vlink_bbr`) as the default UDP congestion controller (with `SSCP` fallback via `VLINK_CC_MODE=sscp`), paired with per-round loss tracking and normalized pacing.
  - Three-mode **multipath scheduler** (`vlink_multipath`): `MAIN_BACKUP` (tier-aware hot standby with hysteresis), `REDUNDANT` (dual-send with 256-packet dedup window), and loss-aware `ECF_STREAM` aggregation.
- **Fast First-Connect & Dynamic Path Promotion**: Layered Happy Eyeballs (`vlink_path_race`) connects immediately on the fastest reachable path and silently promotes to better tiers (`LAN / USB → Direct IPv6 / Punch → Primary Relay → Secondary Bulk Relay`) via `Make-Before-Break`.
- **Tiered Dual-Key Authorization & Zero-Downtime Hot-Swap**:
  - Separates **Level 1 Data Key** (hardware Keychain/Keystore, zero biometric prompts for daily sessions and background handovers) from **Level 3 Admin Root Key** (strict biometric gate for ACL/device management), plus `guest` (TTL) and `operator` roles.
  - Server-side `SO_REUSEPORT` + SQLite WAL + `SIGUSR1` `VLDRAIN` + client `Make-Before-Break` bidirectional drain enables rolling binary upgrades with zero dropped in-flight streams.
- **Pluggable Carriers & Decoupled Strategies**:
  - Layer 1 `vlink_carrier_ops` supports LAN TCP, USB, near-field AWDL/BLE primitives, self-hosted TCP-only `vlink-relay` (with standby pooling and half-open DoS isolation), and external overlay tunnels.
  - Layer 3 `vlink_media_strategy` provides an independent, GOP-aware semi-reliable video scheduler (never drops SPS/PPS headers, drops stale P/B frames under congestion, emits rate-limited PLI requests) without bloating `libvlink_core`.

---

## In Practice

Ranked by what matters most when embedding or deploying `veryLink`:

1. **Lightweight, Seamless, Flexible Networking (VPN-Friendly Coexistence)**: Runs purely in user space and coexists seamlessly alongside existing system VPNs/proxies, with automatic Wi-Fi ↔ cellular handover, dual-port QoS, and dynamic BDP flow control.
2. **Named Home Services + Fine-Grained Self-Management (`vlinkd` + `VeryPass`)**: `vlinkd` publishes local/home HTTP and TCP services externally by name with per-device, per-service ACLs and TTL guest access. `VeryPass` pairs devices via QR or short codes (`SHORTCODE`/`CLAIM_CODE`) while separating silent daily `Data Key` sessions from biometric-gated `Admin Root Key` management.
3. **Blind Relay, Multi-Route Hot-Reload & Hole-Punching Modules (`vlink-relay` + `vlink_relay_punch`)**: `vlink-relay` is a TCP-only blind ciphertext relay with standby pools and zero-drop `SIGHUP` route hot-reload. UDP/IPv6 rendezvous and hole-punching coordination live in the modular `vlink_relay_punch` library and `vlink_demo rv`, keeping standard compatibility (TCP/IPv6/`wss://`) while supporting custom private protocols via `vlink_ext`.
4. **Same-Host IPC & Near-Field Support (`vlink_local_ipc` + Near-Field)**: Kernel-authenticated local IPC (Unix domain sockets / Windows Named Pipes, lock-free SPSC SHM) and offline near-field link primitives (AWDL/BLE) for companion apps, sandboxed helpers, and constrained processes (`< 2 MB` RSS `low_memory_profile`).
5. **Extensible Upper-Layer Apps & Custom Capabilities**: Built to carry arbitrary upper-layer workloads (HTTP/TCP forwarding, allowlisted UDP bridges, realtime control/voice, file sync, browser apps) and custom extensions — plug in new protocol handlers via `vlink_ext` (with `VLCAPS` capability negotiation), custom transports via `vlink_carrier_ops`, or domain-specific scheduling strategies (such as `vlink_media_strategy` and `vlink_sync`) without modifying `libvlink_core`.

---

## Architecture Overview

```text
┌────────────────────────────────────────────────────────────────────────────┐
│ Layer 4: Applications (Streaming, Realtime Control, Mesh, Web E2E, Sync)   │
└────────────────────────────────────┬───────────────────────────────────────┘
┌────────────────────────────────────▼───────────────────────────────────────┐
│ Layer 3: Pluggable Extension Modules (18 Standalone C11 Static Libraries)  │
│  vlink_bbr · vlink_carrier · vlink_cookie · vlink_ext · vlink_handoff      │
│  vlink_lan_group · vlink_local_ipc (/MT) · vlink_media · vlink_mesh_ctrl   │
│  vlink_mesh_socks · vlink_multipath · vlink_path_race · vlink_phys_if      │
│  vlink_relay · vlink_rt_input · vlink_shortcode · vlink_sync · vlink_udp_fwd│
└────────────────────────────────────┬───────────────────────────────────────┘
┌────────────────────────────────────▼───────────────────────────────────────┐
│ Layer 2: Lean Core Kernel (libvlink_core, C11, Frozen ABI)                 │
│  Noise XXpsk3 · VLCAPS · Lane C/R/Stream · BDP & DRR QoS · low_memory      │
│  VLDRAIN / Make-Before-Break · BBRv2/SSCP · vlinkd ACL & VLH1/VLH2         │
└────────────────────────────────────┬───────────────────────────────────────┘
                 Unified Carrier Plugin Boundary (vlink_carrier_ops)
┌──────────────────┬──────────────────┬──────────────────┬───────────────────┐
│ Same-Host / Near │ Direct / Self    │ Browser / Web    │ External Tunnels  │
│ UDS / NamedPipe  │ IPv6 / Cookie    │ WebSocket (wss)  │ Reverse TLS       │
│ SPSC SHM · USB   │ vlink-relay (*)  │ WebRTC DataChan  │ Userspace Overlay │
│ AWDL / BLE       │ SIGHUP reload    │ ServiceWorker SW │ TCP / UDP Bridge  │
└──────────────────┴──────────────────┴──────────────────┴───────────────────┘
```

---

## Common Use Cases

See [USE_CASES.md](USE_CASES.md) for topologies and module mappings:

1. **Prioritized Bulk & Interactive Streaming (Dual-Port QoS)**: Dedicated high-priority local loopback port (`weight = 4`) for latency-sensitive requests plus a concurrency-capped bulk port (`weight = 1`) for background transfers, eliminating stalls over variable WAN links.
2. **Low-Latency Event & Datagram Transport**: Combines `Lane C` reliable ordered messages with `Lane R` unreliable datagrams (`vlink_rt_input` aging queue, stop-realignment, disconnect reset guard) plus offline near-field AWDL/BLE primitives.
3. **VPN-Friendly Private Service Gateway**: `vlinkd` exposes multiple internal HTTP/TCP services behind one authenticated entry point with per-peer/per-service ACLs, TTL-scoped guest access, minimal unauthorized disclosure (`DENIED` / silent drop), and `SIGUSR1` `VLDRAIN` zero-downtime hot-swap; `vlink-relay` provides wildcard `*` standby pools with zero-drop `SIGHUP` route hot-reload.
4. **Control-Plane Registry → Direct Data-Plane Handoff**: Native SDK services register with `vlinkd` for centralized ACL enforcement; authorized clients receive signed short-lived `VLH1` (MAC) or `VLH2` (EdDSA offline-verifiable) handoff tokens to connect directly to the service.
5. **Same-Host Cross-Privilege IPC**: Kernel-authenticated local transport (`vlink_local_ipc`: UDS / Windows Named Pipes with AppContainer/LPAC support, static-CRT `/MT` `vlink_local_ipc_mt`, peer image-path verification, non-destructive disconnect polling, instant accept wake, and lock-free SPSC SHM rings).
6. **Federated Userspace Mesh & SOCKS5**: `vlink_mesh_ctrl` (deterministic `100.64.x.y` CGNAT VIPs, MAC-authenticated multi-`vlinkd` roster with monotonic `upsert_gen` and peer binding, `*.vlink` naming) + `vlink_mesh_socks` (RFC 1928 SOCKS5 with strict IPv4/IPv6 SSRF & DNS-rebinding guards) + runnable `vlink-ctrl` / `vlink-mesh` daemons (including allowlisted `--udp-bridge`).
7. **Zero-Trust Browser & WebRTC P2P Access (`@verylink/web`)**: Zero-dependency ESM SDK (`bindings/web/`) running `Noise_XXpsk3` directly in browsers and Node.js over `WebSocketCarrier` (`wss://`) or `WebRtcDataChannelCarrier` (SDP signaling over `0x93`), plus a CSRF-hardened Service Worker fetch bridge (`verylink-sw.mjs`).
8. **Realtime UDP State Sync & Reconnect-Resume (`vlink_sync`)**: Pure extension-layer 13-byte `HAS_ACK` 64-bit packet delivery notifications (`on_ack`/`on_loss` for delta sync & non-blocking Reliable-Unordered ARQ), RFC 3550 jitter/clock offset estimator, round-robin `UNRELIABLE_LATEST`, and a bounded monotonic `event_id` replay ring for seamless network handover.
9. **Multipath Bonding & Failover**: Combine LAN/direct IPv6, self-hosted `vlink-relay`, and backup carriers with `vlink_multipath` (`MAIN_BACKUP`, `REDUNDANT`, `ECF_STREAM`) and Swift `startDualPath(...)`.

---

## Repository & Module Map

| Area | Path | Description |
|---|---|---|
| **Core Transport** | `include/vlink/`, `src/core/`, `src/crypto/`, `src/identity/` | `libvlink_core`: Noise XXpsk3, SACK/RTO/Pacing, BBRv2/SSCP, FEC, DRR mux, dynamic BDP, `VLCAPS`, `VLDRAIN`, `low_memory_profile`, `vlink_shortcode` |
| **Application Session v1** | [API and example](modules/app_session/README.md) · [Host driver](modules/app_session/include/vlink_app_driver.h) · [Validation (中文)](modules/app_session/VALIDATION.md) · [Tuning (中文)](modules/app_session/OPTIMIZATION.md) · [C design (中文)](wiki/C-Core-Redesign.zh-CN.md) | One host-driven state machine for dedicated encrypted sessions or explicitly selected same-UID IPC. Value handles, bounded queues, service authorization, readiness and deadlines. |
| **Gateway, Relay & Mesh Daemons** | `tools/{vlinkd,vlink_relay,vlink_ctrl,vlink_mesh,vlink_ctl,vlink_access}.c`, `tools/gateway/` | Multi-uplink ACL gateway (`roles_v2`, `SHORTCODE`/`CLAIM_CODE`, `SDK_HANDOFF`), TCP-only standby-pool relay (`SIGHUP` hot-reload), SQLite WAL federated control daemon (`vlink-ctrl`), multi-threaded userspace SOCKS5 & UDP-bridge daemon (`vlink-mesh`) |
| **Decoupled C11 Modules** | `modules/{bbr,carrier,cookie,ext,handoff,lan_group,local_ipc,media,mesh_ctrl,mesh_socks,multipath,path_race,phys_if,relay,rt_input,shortcode,sync,udp_fwd}/` | 18 standalone zero-OS-leak static libraries (`-Wall -Wextra -Werror -Wshadow`), covering congestion control, multipath bonding, IPC, media strategy, mesh/SOCKS5, UDP forwarding, and realtime sync |
| **Browser / Node.js SDK** | `bindings/web/` | Zero-dependency `@verylink/web` ESM SDK (`Noise_XXpsk3`, `WebSocketCarrier`, `WebRtcDataChannelCarrier`, `VeryLinkFetchBridge` Service Worker) |
| **Apple SDK (SwiftPM)** | `Package.swift`, `bindings/swift/`, `bindings/VeryPassKit/`, `bindings/verypass/` | `VeryLink` (3-lane channels, `NetworkObserver`, `Extensions`, keep-alive) & headless `VeryPass` (dual-key vault/data identity, local QoS forwarder, `startBest` / `startDualPath`, `PathPromoter`, admin client) |
| **Android SDK (JNI/Kotlin)** | `bindings/android/` | JNI + Kotlin bindings (`VeryLinkNode`, `VeryLinkLocalForwarder`, `AndroidNetworkObserver`, `AndroidKeyStoreIdentity`) + NDK CMake & `build-aar.sh` |
| **C++ Binding** | `bindings/cpp/` | Header/library wrapper (`verylink.hpp`, `forwarder.hpp`) for C++ hosts |

---

## Quick Start & Verification

See [GETTING_STARTED.md](GETTING_STARTED.md) for a step-by-step walkthrough (including `vlink_demo` loopback examples).

### C11 Core, Daemons & Regression Tests (CMake + Ninja)
```bash
cmake -S . -B build -G Ninja -DVLINK_BUILD_TESTS=ON
cmake --build build
./build/vlink_unit
ctest --test-dir build --output-on-failure
```

### Browser / Node.js SDK (`@verylink/web`)
```bash
node bindings/web/test.mjs
```

### Apple SDK (macOS & iOS Simulator)
```bash
swift test
xcodebuild -scheme VeryLink -destination 'generic/platform=iOS Simulator' CODE_SIGN_ALLOWED=NO build
xcodebuild -scheme VeryPass -destination 'generic/platform=iOS Simulator' CODE_SIGN_ALLOWED=NO build
```

### Android Native Library & AAR Toolchain
```bash
export ANDROID_NDK_HOME=/path/to/android-ndk
./bindings/android/build-aar.sh
```

---

## Security Notes

- **Explicit Identity Pinning**: Sessions reject unauthenticated peers by default across C, Swift, Android, and `@verylink/web` unless explicitly opted out.
- **No Unbounded Exposure**: `vlink-mesh` enforces strict IPv4/IPv6 SSRF guards (blocking loopback, link-local, metadata, and embedded IPv4-in-IPv6 forms) plus post-DNS rebinding checks; `vlink-relay` separates standby pools and drops revoked publishers cleanly on `SIGHUP`.
- **Least-Privilege Keys**: Data-plane keys and biometric-gated admin keys are isolated at the storage layer; temporary secrets and handshake contexts are wiped after use.

---

## Acknowledgements & References

### Vendored & Ported Code
- **[Monocypher](third_party/monocypher/)** (`CC0-1.0` / `BSD-2-Clause`): Vendored cryptographic primitives (X25519, ChaCha20-Poly1305, BLAKE2b).
- **SSCP / SSCP-PROB** (`MIT`): The fallback congestion controller in `src/core/cc.h` / `src/core/cc.c` is ported from SSCP.

### Standards & Protocol Specifications
- **Noise Protocol Framework** (`Noise_XXpsk3_25519_ChaChaPoly_BLAKE2b`)
- **IETF RFCs**: `RFC 7693` (BLAKE2b), `RFC 7748` (X25519), `RFC 8439` (ChaCha20-Poly1305), `RFC 9000` / `RFC 9002` (QUIC transport & loss recovery / PTO), `RFC 8985` (RACK-TLP), `RFC 8260` (SCTP I-DATA), `RFC 9218` (HTTP priorities), `RFC 10069` (Multipath QUIC), `RFC 1928` (SOCKS5), `RFC 3550` (RTP jitter), `RFC 1982` (serial number arithmetic)
- **BBRv2** congestion control model (independent ISO C11 implementation in `src/path/bbr.c`)

### Design References *(ideas only — no source code copied)*
- **Internal prior art**: `peerlink` (identity, Noise XXpsk3 pairing, SAS commit-reveal) and `home-link` (path scoring, Make-Before-Break)
- **Open-source projects**: [Valve GameNetworkingSockets](https://github.com/ValveSoftware/GameNetworkingSockets) (lane scheduling), [Yamux](https://github.com/hashicorp/yamux) & [MsQuic](https://github.com/microsoft/msquic) (flow control & priorities), [iroh](https://github.com/n0-computer/iroh) / [Tailscale](https://github.com/tailscale/tailscale) / [ZeroTier](https://github.com/zerotier/ZeroTierOne) / [libp2p](https://github.com/libp2p) (relay/direct promotion & modular layering), [OpenUU](https://github.com/onekb/OpenUU) (Fake-IP detection, concurrent STUN racing, relay-first direct upgrade, stepped relay ramp-up), and [Syncthing](https://github.com/syncthing/syncthing) / [LocalSend](https://github.com/localsend/localsend) / [KDE Connect](https://invent.kde.org/network/kdeconnect-kde) / [RustDesk](https://github.com/rustdesk/rustdesk).

---

## License

Licensed under the **[Apache License, Version 2.0 (`Apache-2.0`)](LICENSE)**. You may use, modify, and distribute this software for personal, open-source, and commercial purposes, subject to preserving [LICENSE](LICENSE) and [NOTICE](NOTICE).

Third-party component attribution (including Monocypher, CC0-1.0 / BSD-2-Clause, and SSCP-PROB, MIT) is listed in [NOTICE](NOTICE).
