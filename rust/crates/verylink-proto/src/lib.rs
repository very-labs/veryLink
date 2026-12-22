#![forbid(unsafe_code)]

//! Pure-safe Rust implementation of the `veryLink` v2 protocol layer:
//! - QUIC varint & channel ID codec
//! - `VLCAPS` / `VLDRAIN` backward-compatible negotiation & `low_memory_profile` budgets
//! - Bidirectional DRR QoS scheduler & RTT-gated dynamic BDP window auto-tuner
//! - Pluggable `Lane C` sub-protocol extension registry (`vlink_ext`) + TLV codec
//! - Fast First-Connect + 2-win hysteresis dynamic path promotion (`vlink_path_race`)
//! - Real-time audio aging queue, pointer stop-realign, & `ReleaseAll` guard (`vlink_rt_input`)
//! - Standalone Layer 3 GOP-aware semi-reliable media strategy (`vlink_media_strategy`)

pub mod caps;
pub mod ext;
pub mod media;
pub mod mesh_ctrl;
pub mod mesh_socks;
pub mod multipath;
pub mod path_race;
pub mod rt_input;
pub mod scheduler;
pub mod sync;
pub mod varint;
