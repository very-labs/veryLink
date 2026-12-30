# Architecture Overview

![veryLink 4-Layer Architecture](assets/architecture-layers.webp)

`veryLink` strictly separates concerns into **four layers** so the core transport stays tiny, auditable, and easy to embed, while heavy features remain opt-in static libraries or host daemons.

The optional [application driver](../modules/app_session/include/vlink_app_driver.h) schedules dedicated bindings by value handle, readiness and deadline. The host still polls each network node; direct IPC uses the same session state machine without the network engine. See the [C redesign, implementation scope and acceptance criteria · 中文](C-Core-Redesign.zh-CN.md).

---

## Layer-by-Layer Breakdown

### Layer 4 — Applications
Your app or daemon consumes high-level APIs for interactive streaming, realtime control/voice, file sync, federated userspace mesh/SOCKS5, or zero-trust browser access (`@verylink/web`).

### Layer 3 — 19 Standalone C11 Extension Modules
All modules live under `modules/*` and compile warning-free (`-Wall -Wextra -Werror -Wshadow`) with zero OS header leaks in their public headers:

| Category | Modules | Role |
|---|---|---|
| **Scheduling & Congestion** | `vlink_bbr`, `vlink_multipath`, `vlink_path_race`, `vlink_media` | BBRv2 CC, 3-mode multipath bonding, Happy Eyeballs race, GOP-aware video scheduler |
| **Security & Access** | `vlink_cookie`, `vlink_handoff`, `vlink_shortcode`, `vlink_ext` | Stateless anti-spoof cookies, `VLH1`/`VLH2` handoff tokens, burn-on-failure short codes, `VLCAPS` extension registry |
| **Relay, Discovery & Platform** | `vlink_carrier`, `vlink_phys_if`, `vlink_lan_group`, `vlink_relay` | Unified carrier registry, virtual-IF filter, LAN rate-limiting, relay probe/punch/ctl/mesh & untrusted endpoint probe |
| **IPC, Mesh & Sync** | `vlink_local_ipc`, `vlink_mesh_ctrl`, `vlink_mesh_socks`, `vlink_rt_input`, `vlink_sync`, `vlink_udp_fwd`, `vlink_web_session` | Kernel-auth UDS/NamedPipe + lock-free SPSC SHM, `*.vlink` VIP roster, SSRF-hardened SOCKS5, realtime aging queue, 64-bit ACK/loss sync, allowlisted UDP forwarding, Web-frame Noise sessions with L2 priority scheduling |

### Layer 2 — Lean Core Kernel (`libvlink_core`)
- Pure ISO C11, frozen ABI, zero hidden threads (all callbacks run inside caller-driven `vlink_poll()`).
- Vendored `third_party/monocypher` only — no external runtime dependencies, no logging/metrics SDKs.
- Houses `Noise_XXpsk3`, `VLCAPS` negotiation, `Lane C / R / Stream`, dynamic BDP auto-tuning, DRR QoS, `VLDRAIN`, and `low_memory_profile` (`< 2 MB` RSS budget).

### Layer 1 — Unified Carrier Boundary (`vlink_carrier_ops`)
`vlink_carrier_ops` carries **opaque encrypted bytes or datagrams only** — authentication, QoS, and cancellation happen *above* it in Layers 2/3.

- **5 required callbacks**: `dial`, `read`, `write`, `poll_fd` (returns `-1` for callback/WASM environments), `close`.
- **3 optional callbacks**: `send_datagram`, `recv_datagram`, `get_telemetry`.
- **4 capability flags**: `RELIABLE`, `DATAGRAM`, `OUTSOURCED`, `NEARFIELD`.

This clean seam allows plugging in LAN TCP, USB, AWDL/BLE, self-hosted `vlink-relay`, QUIC Datagrams / WebTransport, `wss://`, WebRTC `RTCDataChannel`, or external overlay tunnels without touching core protocol logic.
