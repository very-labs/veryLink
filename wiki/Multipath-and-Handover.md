# Multipath & Handover

![Fast First-Connect, Multipath and Seamless Handover](assets/multipath-handover.webp)

Mobile networks change constantly. `veryLink` is designed around **time to a useful response** — connecting immediately on the fastest reachable path and silently upgrading to better paths without breaking active streams.

---

## Path Promotion Hierarchy

`vlink_path_race` runs layered Happy Eyeballs races across configured candidates and promotes upward when a higher tier becomes healthy:

1. **Tier 1 · LAN / USB** — Lowest latency, highest bandwidth, zero relay cost.
2. **Tier 2 · Direct IPv6 / Hole-Punch** — End-to-end direct via `vlink_relay_punch` / `vlink_cookie`.
3. **Tier 3 · Primary Relay** — Authenticated `vlink-relay` standby pool (may beat a poor direct path).
4. **Tier 4 · Backup / Bulk Relay** — Redundant fallback when higher tiers degrade.

---

## Make-Before-Break Promotion & Graceful Drain

Instead of tearing down the working link before dialing a new candidate:

1. The **old lane** stays alive and continues serving active requests.
2. The **new better lane** connects, authenticates via `Noise_XXpsk3`, and passes health checks in parallel.
3. Once promoted (with hysteresis across consecutive telemetry samples to avoid flapping), new requests switch to the new lane immediately.
4. The replaced lane **drains gracefully for 30 seconds** before closing — eliminating in-flight `ECONNREFUSED` errors. On `stop()` / `stopAsync()` / `deinit`, draining forwarders are cancelled cleanly without leaks.

---

## `vlink_multipath` Bonding Modes (Up to 8 Paths)

`modules/multipath` supports up to `VLINK_MP_MAX_PATHS = 8` active lanes with runtime tuning via `vlink_mp_configure(max_loss_permille, failover_rtt_ms, promote_threshold)`:

| Mode | Behavior | Best For |
|---|---|---|
| **`MAIN_BACKUP`** | Tier-aware hot standby with telemetry-epoch hysteresis and cross-tier RTT failover | Mobile interactive apps, home gateway access |
| **`REDUNDANT`** | Dual-sends across healthy paths with a 256-packet sliding deduplication window | Ultra-low-jitter control, voice, mission-critical events |
| **`ECF_STREAM`** | Size- and loss-aware stream assignment (small requests → low-RTT lane; large segments → high-BW lane) | Mixed API + media streaming, multi-relay bonding |

---

## Activity-Aware Mobile Recovery

Opt-in `vlink_activity` (`DEFAULT` / `INTERACTIVE` / `BACKGROUND`) lets mobile hosts probe aggressively during foreground interaction or a short resume window after waking from sleep, while minimizing cellular wakeups in the background. On Swift, `VeryLinkMultiPathHandle` tracks `_lanePolicies` so live forwarder flips preserve hysteresis and upper-layer policy overrides.
