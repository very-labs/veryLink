//! Ultra-low-latency same-host local IPC (`verylink-ipc`):
//! - `shm_ring`: 100% safe Rust lock-free SPSC ring (`#![forbid(unsafe_code)]` inside `shm_ring.rs`!)
//!   with true 128-byte cache-line separation (`#[repr(C, align(128))]`) and private cached geometry.
//! - `uds`: Kernel-authenticated Unix Domain Socket (`getpeereid` / `SO_PEERCRED`), with strictly
//!   isolated and documented `unsafe` ONLY at the OS FFI syscall boundary.

#[forbid(unsafe_code)]
pub mod shm_ring;
#[cfg(unix)]
pub mod uds;
