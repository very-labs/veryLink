//! Drop-in C ABI for `modules/carrier/include/vlink_carrier_near.h`.

use core::ffi::c_int;
use std::panic::catch_unwind;
use std::ptr;
use std::slice;
use verylink_crypto::near::{self, GattFrame};

/// # Safety
/// - `static_pub` (32B), `salt` (8B), `out_hint` (16B).
#[no_mangle]
pub unsafe extern "C" fn vlink_near_make_hint(static_pub: *const u8, salt: *const u8, out_hint: *mut u8) -> c_int {
    catch_unwind(|| {
        if static_pub.is_null() || salt.is_null() || out_hint.is_null() {
            return -1;
        }
        let mut p = [0u8; 32];
        let mut s = [0u8; 8];
        // SAFETY: Non-NULL readable buffers of exact lengths 32 and 8.
        unsafe {
            ptr::copy_nonoverlapping(static_pub, p.as_mut_ptr(), 32);
            ptr::copy_nonoverlapping(salt, s.as_mut_ptr(), 8);
        }
        let h = near::make_hint(&p, &s);
        // SAFETY: `out_hint` has 16 writable bytes.
        unsafe { ptr::copy_nonoverlapping(h.as_ptr(), out_hint, 16) };
        0
    })
    .unwrap_or(-1)
}

/// # Safety
/// - `static_pub` (32B), `salt` (8B), `hint` (16B).
#[no_mangle]
pub unsafe extern "C" fn vlink_near_match_hint(static_pub: *const u8, salt: *const u8, hint: *const u8) -> c_int {
    catch_unwind(|| {
        if static_pub.is_null() || salt.is_null() || hint.is_null() {
            return 0;
        }
        let mut p = [0u8; 32];
        let mut s = [0u8; 8];
        let mut h = [0u8; 16];
        // SAFETY: Non-NULL readable buffers of exact lengths 32, 8, and 16.
        unsafe {
            ptr::copy_nonoverlapping(static_pub, p.as_mut_ptr(), 32);
            ptr::copy_nonoverlapping(salt, s.as_mut_ptr(), 8);
            ptr::copy_nonoverlapping(hint, h.as_mut_ptr(), 16);
        }
        if near::match_hint(&p, &s, &h) { 1 } else { 0 }
    })
    .unwrap_or(0)
}

/// # Safety
/// - `nonce` (8B), optional `payload` (`payload_len` bytes), `out_buf` (`out_cap` bytes), `out_len` (`usize`).
#[no_mangle]
pub unsafe extern "C" fn vlink_gatt_encode(
    op: c_int,
    nonce: *const u8,
    payload: *const u8,
    payload_len: u16,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> c_int {
    catch_unwind(|| {
        if nonce.is_null() || out_buf.is_null() || out_len.is_null() || (payload_len > 0 && payload.is_null()) {
            return -1;
        }
        let mut n = [0u8; 8];
        // SAFETY: `nonce` has 8 readable bytes.
        unsafe { ptr::copy_nonoverlapping(nonce, n.as_mut_ptr(), 8) };
        let frame = match op {
            0x01 if payload_len == 0 => GattFrame::Open(n),
            0x03 if payload_len == 0 => GattFrame::Close(n),
            0x02 => {
                // SAFETY: `payload` is non-NULL when `payload_len > 0` and has `payload_len` readable bytes.
                let pl = if payload_len == 0 { &[][..] } else { unsafe { slice::from_raw_parts(payload, usize::from(payload_len)) } };
                GattFrame::Data { nonce: n, payload: pl }
            }
            _ => return -1,
        };
        let Some(enc) = near::encode_gatt(frame) else { return -1 };
        if enc.len() > out_cap {
            return -1;
        }
        // SAFETY: `out_buf` has `out_cap >= enc.len()` writable bytes; `out_len` is writable.
        unsafe {
            ptr::copy_nonoverlapping(enc.as_ptr(), out_buf, enc.len());
            ptr::write_unaligned(out_len, enc.len());
        }
        0
    })
    .unwrap_or(-1)
}

/// # Safety
/// - `buf` (`len` bytes), `out_op`, `out_nonce` (8B), optional `out_payload`, optional `out_payload_len`.
#[no_mangle]
pub unsafe extern "C" fn vlink_gatt_decode(
    buf: *const u8,
    len: usize,
    out_op: *mut c_int,
    out_nonce: *mut u8,
    out_payload: *mut *const u8,
    out_payload_len: *mut u16,
) -> c_int {
    catch_unwind(|| {
        if buf.is_null() || out_op.is_null() || out_nonce.is_null() || len < 9 {
            return -1;
        }
        // SAFETY: `buf` is non-NULL with `len` readable bytes.
        let bytes = unsafe { slice::from_raw_parts(buf, len) };
        let Some(frame) = near::decode_gatt(bytes) else { return -1 };
        let (op_code, nonce, pl_ptr, pl_len): (c_int, [u8; 8], *const u8, u16) = match frame {
            GattFrame::Open(n) => (0x01, n, ptr::null(), 0),
            GattFrame::Close(n) => (0x03, n, ptr::null(), 0),
            // SAFETY: `len >= 11` for `Data` so `buf.add(11)` is strictly in-bounds of `buf`.
            GattFrame::Data { nonce, payload } => (0x02, nonce, unsafe { buf.add(11) }, payload.len() as u16),
        };
        // SAFETY: `out_op` and `out_nonce` (8B) are non-NULL writable; optional outputs checked non-NULL.
        unsafe {
            ptr::write_unaligned(out_op, op_code);
            ptr::copy_nonoverlapping(nonce.as_ptr(), out_nonce, 8);
            if !out_payload.is_null() {
                ptr::write_unaligned(out_payload, pl_ptr);
            }
            if !out_payload_len.is_null() {
                ptr::write_unaligned(out_payload_len, pl_len);
            }
        }
        0
    })
    .unwrap_or(-1)
}
