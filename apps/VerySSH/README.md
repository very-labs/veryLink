# VerySSH (iOS)

Native SwiftUI iOS SSH client built on **SwiftTerm** (MIT) + **Citadel / SwiftNIO SSH** (MIT / Apache-2.0) + **VeryPass** (local `veryLink` SwiftPM package).

## Features
- **3 Connection Modes**:
  1. **veryLink Gateway** (`VeryLinkLocalForwarder.startBest`): concurrent racing across LAN/IPv6 direct + domestic single-layer relay + fallback relay to `home/admin/ssh`, zero VPN/Tailscale required.
  2. **veryLink Single-Layer Relay** (`startViaRelayWithDataIdentity`): explicit relay host/port/relayID/gatewayID connection.
  3. **Direct TCP SSH**: standard SSH2 client for any public or LAN host.
- **VeryPass Integration**: shared Keychain Access Group (`com.veryfamily.verypass`), `verypass://` invite enrollment, and LAN `_verylink._tcp` mDNS gateway discovery.
- **Keychain Ed25519 Keys**: hardware-backed Keychain Curve25519 key generation/rotation and 1-tap OpenSSH `ssh-ed25519` public key copy.
- **Mobile Terminal UX**: native `SwiftTerm` VT100/xterm-256color rendering, font scaling (`A-`/`A+`), sticky `Ctrl` modifier, `Esc`/`Tab`/arrow/symbol accessory keyboard bar, and automatic foreground tunnel recovery.

## Build & Test
```bash
cd apps/VerySSH
xcodegen generate
xcodebuild -project VerySSH.xcodeproj -scheme VerySSH -destination 'generic/platform=iOS Simulator' build
```
