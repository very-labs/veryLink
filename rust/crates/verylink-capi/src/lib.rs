//! Drop-in C-ABI static library (`libverylink_capi.a`) implementing the exact public C headers in
//! `modules/{cookie,lan_group,carrier,media,ext,path_race,rt_input}/include/*.h` using pure-safe
//! Rust cores (`verylink-crypto` & `verylink-proto`).
//!
//! Every `unsafe extern "C"` entry point:
//! - Wraps execution in `std::panic::catch_unwind` (never unwinds across C ABI).
//! - Validates all pointers for non-NULL and bounded lengths before dereferencing.
//! - Uses `ptr::copy_nonoverlapping` for uninitialized/potentially-aliasing C output buffers.
//! - Carries an explicit `// SAFETY:` proof on every `unsafe` block (`clippy::undocumented_unsafe_blocks = deny`).

pub mod cookie_capi;
pub mod ext_capi;
pub mod lan_group_capi;
pub mod media_capi;
pub mod near_capi;
pub mod path_race_capi;
pub mod rt_input_capi;
