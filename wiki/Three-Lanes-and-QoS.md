# Three Lanes & QoS

![Three Semantic Lanes and Dual-Port QoS](assets/three-lanes-qos.webp)

Traditional single-stream tunnels suffer from **head-of-line blocking**: a large file download or media segment stalls control RPCs, heartbeats, and pointer events. `veryLink` solves this by multiplexing **three distinct semantic lanes** inside a single `Noise_XXpsk3` encrypted session.

---

## Semantic Lanes Inside One Session

| Lane | Delivery Semantics | Scheduler Priority | Typical Workloads |
|---|---|---|---|
| **`Lane C` (Control)** | Reliable, ordered | Reserved control priority | RPC, ACL/service commands, `vlink_ext` custom protocol frames |
| **`Lane R / T` (Real-Time / Telemetry)** | Unreliable, low-latency datagrams | `3×` scheduler weight | Voice, pointer/input (`vlink_rt_input`), telemetry, allowlisted UDP forwarding (`vlink_udp_fwd`) |
| **`vlink_stream` (Multiplexed Streams)** | Reliable ordered byte streams (`varint`, `64+` slots) | Weighted DRR (`CHAN_PRIO` `1..8`) | HTTP/API forwarding, media segments, file sync |

### Key Real-Time & Flow-Control Features
- **`coalesceKey` (Newest-Wins)**: Stale updates with the same key are overwritten before transmission so receivers never waste bandwidth on outdated telemetry or cursor coordinates.
- **`ttlMS` Expiration**: Real-time datagrams past their deadline are dropped locally instead of clogging weak uplinks.
- **RTT-Gated Dynamic BDP Auto-Tuning**: Streams scale receive windows smoothly from `64 KiB → 2 MiB` (with a hard `16 MiB` per-connection RAM cap) to saturate high-BDP links without OOMing small devices.
- **Instant Cancellation (`CHAN_ABORT`)**: Cancelling a stale HTTP/HLS request immediately frees its stream slot and halts in-flight bytes.
- **GOP-Aware Video Strategy (`vlink_media_strategy`)**: Decoupled Layer 3 helper that preserves SPS/PPS headers, drops stale P/B frames under congestion, and emits rate-limited PLI requests.

---

## Dual-Port QoS for Zero-Code Integration

For existing apps (such as `AVPlayer`, `URLSession`, or gRPC clients), `VeryLinkLocalForwarder` exposes **two local loopback ports** sharing the same encrypted session:

1. **Interactive Port** (`weight = 4`): For latency-sensitive API calls, page loads, and UI actions.
2. **Bulk Port** (`weight = 1`, concurrency-capped, default max `6` streams): For background downloads, prefetching, and large uploads.

Your application keeps speaking plain `127.0.0.1:<port>` while `veryLink` guarantees background bulk traffic never starves interactive requests.

## Web-Frame L2 Priority (`vlink_web_session`)

For browser/WebSocket sessions, `modules/web_session` provides the same priority separation with **byte-budgeted L2 scheduling**, bulk pause/resume, and transfer cancellation — keeping control frames responsive even during saturated uploads.
