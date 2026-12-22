//! Constant-time comparisons and automatic drop-time secret zeroization (`#![forbid(unsafe_code)]`).

use std::sync::atomic::{compiler_fence, Ordering};

/// Constant-time byte-slice equality (returns `false` immediately only on length mismatch).
#[inline(never)]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    // Prevent optimizer from short-circuiting loop
    std::hint::black_box(diff) == 0
}

/// Constant-time check that a key slice is not all zeroes.
#[inline(never)]
pub fn is_nonzero(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    std::hint::black_box(acc) != 0
}

/// Best-effort dead-store-elimination-resistant wipe in safe Rust (`#![forbid(unsafe_code)]`).
#[inline(never)]
pub fn zeroize_slice(buf: &mut [u8]) {
    for slot in buf.iter_mut() {
        *slot = 0u8;
    }
    std::hint::black_box(buf);
    compiler_fence(Ordering::SeqCst);
}

/// Fixed-size secret array that wipes itself automatically on `Drop`.
pub struct Secret<const N: usize>([u8; N]);

impl<const N: usize> std::fmt::Debug for Secret<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}

impl<const N: usize> Secret<N> {
    pub fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }

    pub fn as_mut_bytes(&mut self) -> &mut [u8; N] {
        &mut self.0
    }
}

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
    }
}
