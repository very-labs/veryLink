//! Thin C-ABI drop-in FFI boundary (`libverylink_ffi.a`) exposing Rust `verylink-crypto` &
//! `verylink-proto` to C / C++ / Swift / Android JNI callers.
//!
//! Soundness & aliasing invariants:
//! - Every `extern "C"` entry point wraps execution in `std::panic::catch_unwind` (never unwind across FFI).
//! - Inputs are copied into owned stack buffers (`Secret<32>`, `[u8; 16]`) BEFORE any output pointer is
//!   written, completely eliminating shared/mutable slice aliasing UB even if a C caller aliases buffers!
//! - Output scalar writes use `ptr::write_unaligned` so unaligned C pointers cannot cause UB.
//! - Every `unsafe` block carries an explicit `// SAFETY:` proof.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::panic::catch_unwind;
use std::ptr;
use std::slice;
use verylink_crypto::cookie;
use verylink_crypto::ct::Secret;
use verylink_crypto::lan_group;
use verylink_proto::caps;

/// Compute a 16-byte stateless UDP anti-amplification cookie.
///
/// # Safety
/// - `key_ptr` must point to 32 readable bytes.
/// - `addr` must point to `addr_len` (4 or 16) readable bytes.
/// - `out_cookie` must point to 16 writable bytes (may even alias inputs safely because inputs are copied first).
#[no_mangle]
pub unsafe extern "C" fn vlink_rs_cookie_mint(
    key_ptr: *const u8,
    now_s: u64,
    addr: *const u8,
    addr_len: usize,
    port: u16,
    out_cookie: *mut u8,
) -> i32 {
    catch_unwind(|| {
        if key_ptr.is_null() || addr.is_null() || out_cookie.is_null() {
            return -1;
        }
        let mut sec_buf = [0u8; 32];
        // SAFETY: `key_ptr` is non-NULL and guaranteed 32 readable bytes; `sec_buf` is a distinct stack array.
        unsafe { ptr::copy_nonoverlapping(key_ptr, sec_buf.as_mut_ptr(), 32) };
        let sec = Secret::new(sec_buf);

        let ip = match addr_len {
            4 => {
                let mut b = [0u8; 4];
                // SAFETY: `addr` is non-NULL and `addr_len == 4` readable bytes; `b` is a distinct stack array.
                unsafe { ptr::copy_nonoverlapping(addr, b.as_mut_ptr(), 4) };
                IpAddr::V4(Ipv4Addr::from(b))
            }
            16 => {
                let mut b = [0u8; 16];
                // SAFETY: `addr` is non-NULL and `addr_len == 16` readable bytes; `b` is a distinct stack array.
                unsafe { ptr::copy_nonoverlapping(addr, b.as_mut_ptr(), 16) };
                IpAddr::V6(Ipv6Addr::from(b))
            }
            _ => return -1,
        };
        let Some(ck) = cookie::mint(sec.as_bytes(), now_s, ip, port) else { return -1 };
        // SAFETY: No live references to caller memory exist; `out_cookie` is non-NULL with 16 writable bytes.
        unsafe { ptr::copy_nonoverlapping(ck.as_ptr(), out_cookie, 16) };
        0
    })
    .unwrap_or(-1)
}

/// Verify a 16-byte stateless UDP anti-amplification cookie in constant time.
///
/// # Safety
/// - `key_ptr` must point to 32 readable bytes.
/// - `addr` must point to `addr_len` (4 or 16) readable bytes.
/// - `cookie_in` must point to 16 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn vlink_rs_cookie_verify(
    key_ptr: *const u8,
    now_s: u64,
    addr: *const u8,
    addr_len: usize,
    port: u16,
    cookie_in: *const u8,
) -> i32 {
    catch_unwind(|| {
        if key_ptr.is_null() || addr.is_null() || cookie_in.is_null() {
            return -1;
        }
        let mut sec_buf = [0u8; 32];
        // SAFETY: `key_ptr` is non-NULL with 32 readable bytes; `sec_buf` is a distinct stack array.
        unsafe { ptr::copy_nonoverlapping(key_ptr, sec_buf.as_mut_ptr(), 32) };
        let sec = Secret::new(sec_buf);

        let mut ck = [0u8; 16];
        // SAFETY: `cookie_in` is non-NULL with 16 readable bytes; `ck` is a distinct stack array.
        unsafe { ptr::copy_nonoverlapping(cookie_in, ck.as_mut_ptr(), 16) };

        let ip = match addr_len {
            4 => {
                let mut b = [0u8; 4];
                // SAFETY: `addr` is non-NULL with 4 readable bytes.
                unsafe { ptr::copy_nonoverlapping(addr, b.as_mut_ptr(), 4) };
                IpAddr::V4(Ipv4Addr::from(b))
            }
            16 => {
                let mut b = [0u8; 16];
                // SAFETY: `addr` is non-NULL with 16 readable bytes.
                unsafe { ptr::copy_nonoverlapping(addr, b.as_mut_ptr(), 16) };
                IpAddr::V6(Ipv6Addr::from(b))
            }
            _ => return -1,
        };
        if cookie::verify(sec.as_bytes(), now_s, ip, port, &ck) { 0 } else { -1 }
    })
    .unwrap_or(-1)
}

/// Derive a 32-byte Noise PSK from a 160-bit Crockford Base32 group code.
///
/// # Safety
/// - `code` must point to `code_len` readable UTF-8 bytes.
/// - `out_psk` must point to 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn vlink_rs_group_derive_psk(
    code: *const u8,
    code_len: usize,
    out_psk: *mut u8,
) -> i32 {
    catch_unwind(|| {
        if code.is_null() || out_psk.is_null() || code_len == 0 || code_len > 128 {
            return -1;
        }
        let mut raw = [0u8; 128];
        // SAFETY: `code` is non-NULL with `code_len <= 128` readable bytes; `raw` is a distinct stack array.
        unsafe { ptr::copy_nonoverlapping(code, raw.as_mut_ptr(), code_len) };
        let Ok(s) = std::str::from_utf8(&raw[..code_len]) else { return -1 };
        let Some(psk) = lan_group::derive_group_psk(s) else { return -1 };
        // SAFETY: No live references to caller memory exist; `out_psk` is non-NULL with 32 writable bytes.
        unsafe { ptr::copy_nonoverlapping(psk.as_bytes().as_ptr(), out_psk, 32) };
        0
    })
    .unwrap_or(-1)
}

/// Negotiate v2 session capabilities (`VLCAPS`) for standard or low-memory profile.
///
/// # Safety
/// - If `out_max_win` is non-NULL, it must point to 4 writable bytes (alignment not required).
#[no_mangle]
pub unsafe extern "C" fn vlink_rs_negotiate_caps(
    low_memory: i32,
    peer_caps: u32,
    peer_max_win: u32,
    out_max_win: *mut u32,
) -> u32 {
    catch_unwind(|| {
        let prof = if low_memory != 0 { caps::MemoryProfile::LOW_MEMORY } else { caps::MemoryProfile::STANDARD };
        let (eff_caps, eff_win) = caps::negotiate(
            prof,
            caps::CapsFrame { proto_ver: caps::PROTO_VER, caps_mask: peer_caps, max_stream_win: peer_max_win },
        );
        if !out_max_win.is_null() {
            // SAFETY: `out_max_win` is non-NULL with 4 writable bytes; `write_unaligned` avoids alignment UB.
            unsafe { ptr::write_unaligned(out_max_win, eff_win) };
        }
        eff_caps
    })
    .unwrap_or(0)
}

/// Verify slice helper kept unused only if needed; ensure zero dead warnings.
#[allow(dead_code)]
fn _assert_no_raw_slice_alias(_: &[u8]) {
    let _ = slice::from_ref(&0u8);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_cookie_and_caps_roundtrip() {
        let sec = [0x44u8; 32];
        let ip4 = [198u8, 51, 100, 10];
        let mut ck = [0u8; 16];
        // SAFETY: All stack buffers have exact required lengths.
        assert_eq!(unsafe { vlink_rs_cookie_mint(sec.as_ptr(), 1000, ip4.as_ptr(), 4, 17025, ck.as_mut_ptr()) }, 0);
        // SAFETY: All stack buffers have exact required lengths.
        assert_eq!(unsafe { vlink_rs_cookie_verify(sec.as_ptr(), 1010, ip4.as_ptr(), 4, 17025, ck.as_ptr()) }, 0);
        // SAFETY: NULL pointer must fail safely without UB or panic.
        assert_eq!(unsafe { vlink_rs_cookie_mint(ptr::null(), 1000, ip4.as_ptr(), 4, 17025, ck.as_mut_ptr()) }, -1);

        let mut win = 0u32;
        // SAFETY: `&mut win` is a valid writable `u32`.
        let c = unsafe { vlink_rs_negotiate_caps(1, caps::LOCAL_CAPS, caps::MAX_STREAM_WIN, &mut win) };
        assert_eq!(c, caps::LOCAL_CAPS);
        assert_eq!(win, caps::INITIAL_STREAM_WIN);
    }
}
