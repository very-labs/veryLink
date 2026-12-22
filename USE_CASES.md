# Use Cases & Topologies

**English** | [简体中文](USE_CASES.zh-CN.md)

`veryLink` is designed for applications that need encrypted, low-latency, multi-path connectivity **without requiring a system VPN slot, TUN interface, or root privileges**.

---

## 1. VPN-Friendly Private Service Gateway (Mobile / Desktop → Home or Edge Server)

Expose internal HTTP/TCP services behind a single authenticated gateway (`vlinkd`) with per-device, per-service ACLs and optional self-hosted TCP relay standby pools (`vlink-relay`).

```text
Mobile / Desktop App (VeryLink / VeryPass)
  ├─ LAN / IPv6 Direct (preferred)
  └─ vlink-relay (blind ciphertext standby pool)
        └─▶ vlinkd (ACL, TTL guests, SHORTCODE/CLAIM_CODE, SIGUSR1 VLDRAIN)
              ├─▶ Internal HTTP Service A
              └─▶ Internal TCP Service B
```

**Why it fits:**
- Coexists cleanly with existing system VPNs or proxies.
- Data-plane keys stay unlocked without biometric prompts; admin/ACL keys stay isolated behind hardware biometrics.
- Rolling upgrades use `SO_REUSEPORT` + `SIGUSR1` `VLDRAIN` + client `Make-Before-Break`.

---

## 2. Dual-Port QoS for Mixed Interactive & Bulk Traffic

Run latency-sensitive API requests and heavy background downloads over **one encrypted session** without head-of-line blocking:

- **High-priority loopback port** (`weight = 4`): API calls, playback manifests, interactive control.
- **Bulk loopback port** (`weight = 1`, concurrency-capped): large downloads, preloading, thumbnails.
- **Dynamic BDP & DRR**: per-stream flow control scales `64 KiB → 2 MiB` under RTT gating (with a hard `16 MiB` per-connection RAM cap), and `CHAN_ABORT` cancels stale requests in 1 RTT.

---

## 3. Low-Latency Realtime Control, Telemetry & Media

Combine three semantic lanes in a single session:
- **`Lane C` (Control)**: reliable ordered RPC, pairing, and extension signaling (`vlink_ext`).
- **`Lane R / T` (Realtime / Telemetry)**: unreliable datagrams with `3×` scheduler weight, `coalesceKey` newest-wins replacement, and `ttlMS` expiry.
- **`vlink_media_strategy` (Optional Layer 3)**: GOP-aware video scheduling that protects parameter sets (SPS/PPS), drops stale P/B frames under congestion, and emits rate-limited PLI requests.
- **`vlink_sync` (Optional Layer 3)**: 13-byte `HAS_ACK` 64-bit packet delivery notifications, RFC 3550 jitter/clock estimation, and a monotonic `event_id` replay ring for seamless Wi-Fi ↔ cellular handovers.

---

## 4. Federated Userspace Mesh & SOCKS5 (Zero-TUN)

Connect multiple sites and developer machines using userspace `vlink-ctrl` + `vlink-mesh` without installing kernel drivers or modifying routing tables:

- Deterministic `100.64.x.y` CGNAT virtual IPs and `*.vlink` names (`vlink_mesh_ctrl`, MAC-authenticated roster with monotonic `upsert_gen`).
- Localhost RFC 1928 SOCKS5 proxy (`vlink_mesh_socks`) with strict IPv4/IPv6 SSRF guards and post-DNS rebinding checks.
- Optional allowlisted UDP forwarding bridge (`vlink-mesh --udp-allow ... --udp-bridge ...`) using connected per-flow loopback sockets (`vlink_udp_fwd`).

---

## 5. Zero-Trust Browser & WebRTC P2P Access (`@verylink/web`)

Embed end-to-end `Noise_XXpsk3` directly in web apps or Node.js services with zero npm dependencies:

- **`WebSocketCarrier`**: traverse corporate firewalls/CDNs over standard `wss://` without requiring TURN/UDP.
- **`WebRtcDataChannelCarrier`**: browser-to-peer data channels using `0x93` SDP signaling.
- **`VeryLinkFetchBridge` (`verylink-sw.mjs`)**: Service Worker fetch bridge with CSRF origin/mode checks, streaming body limits, and path normalization.

---

## 6. Same-Host Cross-Privilege IPC

Use `vlink_local_ipc` (Unix domain sockets / Windows Named Pipes, AppContainer/LPAC support, static-CRT `/MT` build option) for authenticated local communication between a host daemon, helper tools, and sandboxed plugins — including peer image-path verification and lock-free SPSC shared memory rings.

---

## 7. Multipath Bonding & Seamless Failover

Pair LAN/direct IPv6 paths with backup relay paths via `vlink_multipath` and Swift `startDualPath(...)`:

| Mode | Behavior | Best For |
|---|---|---|
| `MAIN_BACKUP` | Lowest-RTT healthy tier with per-path hysteresis | Lowest bandwidth cost, mobile handovers |
| `REDUNDANT` | Dual-send with 256-packet dedup window | Critical control / voice / input datagrams |
| `ECF_STREAM` | Loss-aware estimated-completion-time scheduling | Large transfers across heterogeneous links |

---

## 8. Companion Apps for Smart Hardware & Local Appliances

With `low_memory_profile` (`< 2 MB` RSS budget), pure ISO C11 optional modules, and `vlink_shortcode` ephemeral 6-digit / Base32 pairing, `veryLink` fits embedded devices, local gateways, and mobile companion apps where installing a system VPN profile is unacceptable.
