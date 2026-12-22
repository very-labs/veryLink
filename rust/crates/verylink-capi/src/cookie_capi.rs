//! Drop-in C ABI for `modules/cookie/include/vlink_cookie.h`.

use core::ffi::c_int;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::panic::catch_unwind;
use std::ptr;
use verylink_crypto::cookie;
use verylink_crypto::ct::Secret;

/// # Safety
/// - `key_ptr` must point to 32 readable bytes.
/// - `peer_addr` must point to `addr_len` (4 or 16) readable bytes.
/// - `out_cookie` must point to 16 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn vlink_cookie_mint(
    key_ptr: *const u8,
    now_s: u64,
    peer_addr: *const u8,
    addr_len: usize,
    peer_port: u16,
    out_cookie: *mut u8,
) -> c_int {
    catch_unwind(|| {
        if key_ptr.is_null() || peer_addr.is_null() || out_cookie.is_null() || (addr_len != 4 && addr_len != 16) {
            return -1;
        }
        let mut sec = Secret::new([0u8; 32]);
        // SAFETY: `key_ptr` is non-NULL with 32 readable bytes; copied directly into `Secret<32>` (zero stack remnant).
        unsafe { ptr::copy_nonoverlapping(key_ptr, sec.as_mut_bytes().as_mut_ptr(), 32) };
        let ip = if addr_len == 4 {
            let mut b = [0u8; 4];
            // SAFETY: `peer_addr` is non-NULL with 4 readable bytes.
            unsafe { ptr::copy_nonoverlapping(peer_addr, b.as_mut_ptr(), 4) };
            IpAddr::V4(Ipv4Addr::from(b))
        } else {
            let mut b = [0u8; 16];
            // SAFETY: `peer_addr` is non-NULL with 16 readable bytes.
            unsafe { ptr::copy_nonoverlapping(peer_addr, b.as_mut_ptr(), 16) };
            IpAddr::V6(Ipv6Addr::from(b))
        };
        let Some(ck) = cookie::mint(sec.as_bytes(), now_s, ip, peer_port) else { return -1 };
        // SAFETY: `out_cookie` is non-NULL with 16 writable bytes; `ck` is a distinct stack array.
        unsafe { ptr::copy_nonoverlapping(ck.as_ptr(), out_cookie, 16) };
        0
    })
    .unwrap_or(-1)
}

/// # Safety
/// - `key_ptr` must point to 32 readable bytes.
/// - `peer_addr` must point to `addr_len` (4 or 16) readable bytes.
/// - `cookie_in` must point to 16 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn vlink_cookie_verify(
    key_ptr: *const u8,
    now_s: u64,
    peer_addr: *const u8,
    addr_len: usize,
    peer_port: u16,
    cookie_in: *const u8,
) -> c_int {
    catch_unwind(|| {
        if key_ptr.is_null() || peer_addr.is_null() || cookie_in.is_null() || (addr_len != 4 && addr_len != 16) {
            return -1;
        }
        let mut sec = Secret::new([0u8; 32]);
        // SAFETY: `key_ptr` is non-NULL with 32 readable bytes; copied directly into `Secret<32>`.
        unsafe { ptr::copy_nonoverlapping(key_ptr, sec.as_mut_bytes().as_mut_ptr(), 32) };
        let mut ck = [0u8; 16];
        // SAFETY: `cookie_in` is non-NULL with 16 readable bytes.
        unsafe { ptr::copy_nonoverlapping(cookie_in, ck.as_mut_ptr(), 16) };
        let ip = if addr_len == 4 {
            let mut b = [0u8; 4];
            // SAFETY: `peer_addr` is non-NULL with 4 readable bytes.
            unsafe { ptr::copy_nonoverlapping(peer_addr, b.as_mut_ptr(), 4) };
            IpAddr::V4(Ipv4Addr::from(b))
        } else {
            let mut b = [0u8; 16];
            // SAFETY: `peer_addr` is non-NULL with 16 readable bytes.
            unsafe { ptr::copy_nonoverlapping(peer_addr, b.as_mut_ptr(), 16) };
            IpAddr::V6(Ipv6Addr::from(b))
        };
        if cookie::verify(sec.as_bytes(), now_s, ip, peer_port, &ck) { 0 } else { -1 }
    })
    .unwrap_or(-1)
}
