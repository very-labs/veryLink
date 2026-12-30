# Dual-Key Security & Pairing

![Dual-Key Isolation and Zero-Trust Pairing](assets/dual-key-security.webp)

`veryLink` enforces **default-deny peer authentication** everywhere (C, Swift, Android, and `@verylink/web`). Convenience never compromises administrative control because daily data-plane access and privileged management use **physically separate keys**.

---

## Tiered Dual-Key Isolation

| Tier | Storage | Biometric Gate | Purpose |
|---|---|---|---|
| **Level 1 · Data Key** | Hardware Keychain / Android Keystore (shared family Access Group supported via `VeryPassDataIdentity`) | None (silent) | Daily encrypted sessions, background reconnects, Wi-Fi ↔ 5G handover |
| **Level 3 · Admin Root Key** | Hardware biometric vault (`VeryPassAdminVault`, `.biometryCurrentSet` + ChaCha20-Poly1305) | Required | Device pairing/revocation, ACL edits, `PAUSE/RESUME`, role changes (`guest` TTL / `operator`) |

> **Security invariant**: `vlink_grant_store` / `vlinkd` admin root keys remain strictly isolated from data-plane keys, and temporary secrets are wiped after use.

---

## Cryptographic & Pairing Primitives

- **Session Encryption**: `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2b` (vendored `third_party/monocypher`) with pinned 64-hex X25519 device identities.
- **QR / SAS / Group Token Pairing**: Canonical `PT2` payloads pinned to exact gateway identity plus a one-time 32-byte Noise PSK.
- **Ephemeral Short Codes (`vlink_shortcode`)**: 6-digit numeric or 8-char Crockford Base32 (`SHORTCODE` / `CLAIM_CODE`) with typo normalization, 3-attempt auto-burn against brute force, and single-use consumption.
- **First-Time Manager Claim (`VLB1`)**: Restricted strictly to unclaimed gateways on **private LAN IPv4** (`10/8`, `172.16/12`, `192.168/16`, `127.0.0.1`) with a 6-digit local PIN — rejecting public IPs, leading zeros, and proxy Fake-IP (`198.18.0.0/15`).
- **Untrusted Endpoint Probing (`vlink_relay_probe` / `endpoint_probe.h`)**: Probing a user-entered `host:port` only checks UDP STUN or TCP reachability. `out->trusted` is **always `0` / `false`** across C, bridge, and Swift. Callers must pin `gatewayID` / `relayID` before connecting.

---

## Built-In Hardening Checklist

- Strict IPv4/IPv6 SSRF guards in `src/mesh/mesh_socks.c` (blocks `fd00:ec2::/32`, `::/96`, `::ffff:0:0:0/96`, `2002::/16`, `2001::/32`, `64:ff9b::/96`, octal/hex IP tricks, and DNS rebinding).
- Monotonic `upsert_gen` and authenticated session-peer binding in `vlink_mesh_ctrl` (prevents downgrade replay and SDP/HELLO spoofing).
- CSRF-hardened Service Worker fetch bridge (`bindings/web/verylink-sw.mjs`).
- Minimal unauthorized disclosure (`DENIED` / silent drop).
