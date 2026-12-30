# Gateway, Relay & Mesh

![Gateway, Blind Relay and Federated Mesh Topology](assets/gateway-relay-mesh.webp)

`veryLink` ships lean, single-process C11 daemons under `tools/` for self-hosted deployments. Server capacities use startup flags with one-time `calloc()` so the same release binary scales cleanly from tiny edge boxes to larger nodes.

---

## `vlinkd` — Named ACL Gateway

`vlinkd` publishes local/home HTTP and TCP services externally **by service name** behind one authenticated entry point:

- **Per-device × per-service ACLs** with `roles_v2` (`guest` TTL, `operator`, `admin`), `SHORTCODE`/`CLAIM_CODE` onboarding, and `PAUSE/RESUME` forwarding toggle.
- **Swappable grant storage** (`tools/gateway/grants.h` exposes `vlink_grant_store_ops` with a SQLite WAL adapter, keeping storage backends replaceable).
- **Control-plane → direct data-plane handoff (`VLH1` / `VLH2`)**: Authorized clients receive signed short-lived tokens to connect directly to native SDK services.
- **Zero-downtime hot-swap**: `SO_REUSEPORT` + SQLite WAL + `SIGUSR1` `VLDRAIN` lets a new `vlinkd` binary take over traffic while the old process flushes in-flight streams.
- **Runtime capacity flags**: `--max-clients`, `--max-routes`, `--max-uplinks`.

---

## `vlink-relay` — Blind TCP Standby Pool

`vlink-relay` is a **TCP-only blind ciphertext relay** — it never decrypts traffic and has no access to application plaintext:

- **Wildcard `*` standby pools** for fast pairing between publishers and callers behind NAT.
- **Zero-drop `SIGHUP` route hot-reload**: Atomic policy table swap preserves active bridges; errors keep the previous table intact.
- **Half-open DoS isolation** and bounded metrics reporting (`VLINK_METRICS_SECONDS`).
- **Runtime capacity flags**: `--max-clients`, `--max-rules`, `--max-pool-per-route`.
- **Modular UDP/IPv6 punching**: Kept out of `vlink-relay` inside `vlink_relay_punch` and `vlink_demo rv`.

---

## `vlink-ctrl` & `vlink-mesh` — Federated Userspace Mesh & SOCKS5

- **`vlink_mesh_ctrl`**: Deterministic `100.64.x.y` CGNAT VIPs, `*.vlink` naming, MAC-authenticated roster with monotonic `upsert_gen` anti-replay and peer pubkey binding, plus WebRTC SDP signaling (`0x93`).
- **`vlink_mesh_socks` / `vlink-mesh`**: Multi-threaded loopback RFC 1928 SOCKS5 proxy with strict IPv4/IPv6 SSRF & DNS-rebinding guards, plus allowlisted `--udp-bridge`.
- **Runtime capacity flags**: `--max-workers`, `--idle-timeout-ms`, `--connect-timeout-ms`.
