#![forbid(unsafe_code)]

//! Pure-safe Rust cryptographic primitives for `veryLink` (`#![forbid(unsafe_code)]`, zero external deps):
//! - RFC 7693 BLAKE2b (unkeyed & keyed MAC, verified against official RFC 7693 test vectors)
//! - Constant-time verification (`ct_eq`) & automatic secret zeroization on drop (`Zeroizing`)
//! - Wire-compatible `VLH1` signed DIRECT_SDK Handoff Tokens (`vlink_handoff`)
//! - Wire-compatible stateless UDP anti-amplification Cookie (`vlink_cookie`)
//! - Wire-compatible 160-bit Crockford Base32 group PSK & zero-amplification LAN discovery (`vlink_lan_group`)
//! - Wire-compatible AWDL/BLE privacy hint & WinRT BLE GATT framing (`vlink_carrier_near`)

pub mod aead;
pub mod blake2b;
pub mod cookie;
pub mod ct;
pub mod curve25519;
pub mod handoff;
pub mod lan_group;
pub mod near;
pub mod noise;
