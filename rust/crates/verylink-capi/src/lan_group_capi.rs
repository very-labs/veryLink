//! Drop-in C ABI for `modules/lan_group/include/vlink_lan_group.h`.

use core::ffi::{c_char, c_int, CStr};
use std::panic::catch_unwind;
use std::ptr;
use std::slice;
use verylink_crypto::lan_group;

#[repr(C)]
#[derive(Debug)]
pub struct VlinkLanRatelimit {
    pub initialized: c_int,
    pub last_ms: u64,
    pub tokens_milli: u32,
    pub burst_milli: u32,
    pub rate_per_sec: u32,
}

/// # Safety
/// - `code_str` must be a valid NUL-terminated C string.
/// - `out_psk` must point to 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn vlink_group_derive_psk(code_str: *const c_char, out_psk: *mut u8) -> c_int {
    catch_unwind(|| {
        if code_str.is_null() || out_psk.is_null() {
            return -1;
        }
        // SAFETY: Caller guarantees NUL-terminated `code_str`.
        let Ok(s) = (unsafe { CStr::from_ptr(code_str) }).to_str() else { return -1 };
        let Some(psk) = lan_group::derive_group_psk(s) else { return -1 };
        // SAFETY: `out_psk` has 32 writable bytes and does not overlap `psk`.
        unsafe { ptr::copy_nonoverlapping(psk.as_bytes().as_ptr(), out_psk, 32) };
        0
    })
    .unwrap_or(-1)
}

/// # Safety
/// - `nonce` must point to 16 readable bytes; `out_pkt` must point to 600 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn vlink_lan_probe_build(nonce: *const u8, now_s: u64, out_pkt: *mut u8) -> c_int {
    catch_unwind(|| {
        if nonce.is_null() || out_pkt.is_null() {
            return -1;
        }
        let mut n = [0u8; 16];
        // SAFETY: `nonce` has 16 readable bytes.
        unsafe { ptr::copy_nonoverlapping(nonce, n.as_mut_ptr(), 16) };
        let pkt = lan_group::build_lan_probe(&n, now_s);
        // SAFETY: `out_pkt` has 600 writable bytes.
        unsafe { ptr::copy_nonoverlapping(pkt.as_ptr(), out_pkt, lan_group::LAN_PROBE_LEN) };
        0
    })
    .unwrap_or(-1)
}

/// # Safety
/// - `pkt` must point to `len` readable bytes; `out_nonce` must point to 16 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn vlink_lan_probe_parse(pkt: *const u8, len: usize, now_s: u64, out_nonce: *mut u8) -> c_int {
    catch_unwind(|| {
        if pkt.is_null() || out_nonce.is_null() || len < lan_group::LAN_PROBE_LEN || len > isize::MAX as usize {
            return -1;
        }
        // SAFETY: `pkt` is non-NULL with `len` readable bytes.
        let bytes = unsafe { slice::from_raw_parts(pkt, len) };
        let Some(n) = lan_group::parse_lan_probe(bytes, now_s) else { return -1 };
        // SAFETY: `out_nonce` has 16 writable bytes.
        unsafe { ptr::copy_nonoverlapping(n.as_ptr(), out_nonce, 16) };
        0
    })
    .unwrap_or(-1)
}

/// # Safety
/// - `nonce` (16B), `static_pub` (32B), `device_name` (NUL-terminated), `out_pkt` (`out_cap` bytes), `out_len` (aligned `usize`).
#[no_mangle]
pub unsafe extern "C" fn vlink_lan_reply_build(
    nonce: *const u8,
    static_pub: *const u8,
    tcp_port: u16,
    device_name: *const c_char,
    out_pkt: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> c_int {
    catch_unwind(|| {
        if nonce.is_null() || static_pub.is_null() || device_name.is_null() || out_pkt.is_null() || out_len.is_null() {
            return -1;
        }
        let mut n = [0u8; 16];
        let mut pubk = [0u8; 32];
        // SAFETY: `nonce` has 16 readable bytes and `static_pub` has 32 readable bytes.
        unsafe {
            ptr::copy_nonoverlapping(nonce, n.as_mut_ptr(), 16);
            ptr::copy_nonoverlapping(static_pub, pubk.as_mut_ptr(), 32);
        }
        // SAFETY: `device_name` is a valid NUL-terminated C string.
        let Ok(name) = (unsafe { CStr::from_ptr(device_name) }).to_str() else { return -1 };
        let Some(reply) = lan_group::build_lan_reply(&n, &pubk, tcp_port, name) else { return -1 };
        if reply.len() > out_cap {
            return -1;
        }
        // SAFETY: `out_pkt` has at least `reply.len()` writable bytes; `out_len` is non-NULL writable `usize`.
        unsafe {
            ptr::copy_nonoverlapping(reply.as_ptr(), out_pkt, reply.len());
            ptr::write_unaligned(out_len, reply.len());
        }
        0
    })
    .unwrap_or(-1)
}

/// # Safety
/// - `pkt` (`len` bytes), `expected_nonce` (16B), `expected_pub` (32B), optional `out_tcp_port` and `out_name` (`name_cap` bytes).
#[no_mangle]
pub unsafe extern "C" fn vlink_lan_reply_verify(
    pkt: *const u8,
    len: usize,
    expected_nonce: *const u8,
    expected_pub: *const u8,
    out_tcp_port: *mut u16,
    out_name: *mut c_char,
    name_cap: usize,
) -> c_int {
    catch_unwind(|| {
        if pkt.is_null() || expected_nonce.is_null() || expected_pub.is_null() || len == 0 || len > lan_group::LAN_REPLY_MAX {
            return -1;
        }
        let mut n = [0u8; 16];
        let mut pubk = [0u8; 32];
        // SAFETY: `expected_nonce` (16B), `expected_pub` (32B), and `pkt` (`len` B) are guaranteed readable.
        let bytes = unsafe {
            ptr::copy_nonoverlapping(expected_nonce, n.as_mut_ptr(), 16);
            ptr::copy_nonoverlapping(expected_pub, pubk.as_mut_ptr(), 32);
            slice::from_raw_parts(pkt, len)
        };
        let Some((port, name)) = lan_group::verify_lan_reply(bytes, &n, &pubk) else { return -1 };
        if !out_tcp_port.is_null() {
            // SAFETY: `out_tcp_port` is non-NULL writable `u16`.
            unsafe { ptr::write_unaligned(out_tcp_port, port) };
        }
        if !out_name.is_null() && name_cap > 0 {
            let nb = name.as_bytes();
            let copy_n = nb.len().min(name_cap - 1);
            // SAFETY: `out_name` has `name_cap` writable bytes; `copy_n < name_cap`.
            unsafe {
                ptr::copy_nonoverlapping(nb.as_ptr(), out_name.cast::<u8>(), copy_n);
                *out_name.add(copy_n) = 0;
            }
        }
        0
    })
    .unwrap_or(-1)
}

/// # Safety
/// - `rl` must point to writable `VlinkLanRatelimit` (or NULL).
#[no_mangle]
pub unsafe extern "C" fn vlink_lan_ratelimit_init(rl: *mut VlinkLanRatelimit, burst: u32, rate_per_sec: u32) {
    let _ = catch_unwind(|| {
        if rl.is_null() {
            return;
        }
        let b = if burst == 0 { 16 } else { burst.min(1000) };
        let r = if rate_per_sec == 0 { 8 } else { rate_per_sec.min(1000) };
        let val = VlinkLanRatelimit {
            initialized: 1,
            last_ms: 0,
            tokens_milli: b * 1000,
            burst_milli: b * 1000,
            rate_per_sec: r,
        };
        // SAFETY: `rl` is non-NULL writable `VlinkLanRatelimit`.
        unsafe { ptr::write(rl, val) };
    });
}

/// # Safety
/// - `rl` must point to an initialized `VlinkLanRatelimit`.
#[no_mangle]
pub unsafe extern "C" fn vlink_lan_ratelimit_allow(rl: *mut VlinkLanRatelimit, now_ms: u64) -> c_int {
    catch_unwind(|| {
        if rl.is_null() {
            return 0;
        }
        // SAFETY: `rl` is non-NULL and exclusively accessed during this C call.
        let r = unsafe { &mut *rl };
        if r.initialized == 0 {
            return 0;
        }
        if r.last_ms != 0 && now_ms > r.last_ms {
            let elapsed = (now_ms - r.last_ms).min(60_000);
            let add = elapsed.saturating_mul(u64::from(r.rate_per_sec));
            let next = u64::from(r.tokens_milli).saturating_add(add).min(u64::from(r.burst_milli));
            r.tokens_milli = next as u32;
        }
        r.last_ms = now_ms;
        if r.tokens_milli < 1000 {
            return 0;
        }
        r.tokens_milli -= 1000;
        1
    })
    .unwrap_or(0)
}
