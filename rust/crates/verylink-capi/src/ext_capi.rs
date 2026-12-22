//! Drop-in C ABI for `modules/ext/include/vlink_ext.h`.

use core::ffi::{c_char, c_int, c_void, CStr};
use std::panic::catch_unwind;
use std::ptr;
use std::slice;
use verylink_proto::ext;

pub type VlinkExtHandlerFn = Option<unsafe extern "C" fn(*mut c_void, u8, *const u8, usize) -> c_int>;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VlinkExtEntry {
    pub used: c_int,
    pub name: [c_char; 32],
    pub cap_bit: u32,
    pub min_type: u8,
    pub max_type: u8,
    pub handler: VlinkExtHandlerFn,
    pub ctx: *mut c_void,
}

#[repr(C)]
#[derive(Debug)]
pub struct VlinkExtRegistry {
    pub entries: [VlinkExtEntry; 16],
    pub local_mask: u32,
}

/// # Safety
/// - `reg` must point to writable `VlinkExtRegistry` (or NULL).
#[no_mangle]
pub unsafe extern "C" fn vlink_ext_registry_init(reg: *mut VlinkExtRegistry) {
    let _ = catch_unwind(|| {
        if !reg.is_null() {
            // SAFETY: `reg` is non-NULL writable `VlinkExtRegistry`.
            unsafe { ptr::write_bytes(reg, 0, 1) };
        }
    });
}

#[no_mangle]
pub extern "C" fn vlink_ext_is_reserved_type(msg_type: u8) -> c_int {
    if ext::is_reserved_type(msg_type) { 1 } else { 0 }
}

fn entry_name_eq(name: &[c_char; 32], target: &[u8]) -> bool {
    let len = name.iter().position(|&c| c == 0).unwrap_or(32);
    len == target.len() && name[..len].iter().zip(target.iter()).all(|(&c, &b)| (c as u8) == b)
}

/// # Safety
/// - `reg` must point to initialized `VlinkExtRegistry`; `name` must be valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn vlink_ext_register(
    reg: *mut VlinkExtRegistry,
    name: *const c_char,
    cap_bit: u32,
    min_type: u8,
    max_type: u8,
    handler: VlinkExtHandlerFn,
    ctx: *mut c_void,
) -> c_int {
    catch_unwind(|| {
        if reg.is_null() || name.is_null() || handler.is_none() || min_type > max_type {
            return -1;
        }
        if cap_bit != 0 && !cap_bit.is_power_of_two() {
            return -1;
        }
        // Copy `name` into a stack buffer BEFORE creating `&mut *reg` to prevent aliasing UB!
        let mut name_buf = [0u8; 32];
        let name_len = {
            // SAFETY: `name` is non-NULL NUL-terminated string.
            let Ok(name_s) = (unsafe { CStr::from_ptr(name) }).to_str() else { return -1 };
            let nb = name_s.as_bytes();
            if nb.is_empty()
                || nb.len() >= 32
                || !nb.iter().all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
            {
                return -1;
            }
            name_buf[..nb.len()].copy_from_slice(nb);
            nb.len()
        };
        let name_slice = &name_buf[..name_len];
        for t in min_type..=max_type {
            if ext::is_reserved_type(t) {
                return -1;
            }
        }
        // SAFETY: `reg` is non-NULL writable `VlinkExtRegistry` and `CStr` borrow has ended.
        let r = unsafe { &mut *reg };
        let mut free_idx = None;
        for (i, e) in r.entries.iter().enumerate() {
            if e.used == 0 {
                if free_idx.is_none() {
                    free_idx = Some(i);
                }
                continue;
            }
            if entry_name_eq(&e.name, name_slice) {
                return -1;
            }
            if cap_bit != 0 && e.cap_bit == cap_bit {
                return -1;
            }
            if min_type <= e.max_type && e.min_type <= max_type {
                return -1;
            }
        }
        let Some(idx) = free_idx else { return -1 };
        let e = &mut r.entries[idx];
        e.used = 1;
        e.name = [0; 32];
        for (dst, &b) in e.name.iter_mut().zip(name_slice.iter()) {
            *dst = b as c_char;
        }
        e.cap_bit = cap_bit;
        e.min_type = min_type;
        e.max_type = max_type;
        e.handler = handler;
        e.ctx = ctx;
        r.local_mask |= cap_bit;
        0
    })
    .unwrap_or(-1)
}

/// # Safety
/// - `reg` must point to initialized `VlinkExtRegistry`; `name` must be valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn vlink_ext_unregister(reg: *mut VlinkExtRegistry, name: *const c_char) -> c_int {
    catch_unwind(|| {
        if reg.is_null() || name.is_null() {
            return -1;
        }
        // Copy `name` to stack BEFORE borrowing `&mut *reg` so `vlink_ext_unregister(&reg, reg.entries[i].name)` is UB-free!
        let mut name_buf = [0u8; 32];
        let name_len = {
            // SAFETY: `name` is valid NUL-terminated C string.
            let bytes = (unsafe { CStr::from_ptr(name) }).to_bytes();
            if bytes.is_empty() || bytes.len() >= 32 {
                return -1;
            }
            name_buf[..bytes.len()].copy_from_slice(bytes);
            bytes.len()
        };
        let name_slice = &name_buf[..name_len];
        // SAFETY: `reg` is non-NULL writable `VlinkExtRegistry` and `CStr` borrow has ended.
        let r = unsafe { &mut *reg };
        for e in &mut r.entries {
            if e.used == 0 {
                continue;
            }
            if entry_name_eq(&e.name, name_slice) {
                r.local_mask &= !e.cap_bit;
                *e = VlinkExtEntry { used: 0, name: [0; 32], cap_bit: 0, min_type: 0, max_type: 0, handler: None, ctx: ptr::null_mut() };
                return 0;
            }
        }
        -1
    })
    .unwrap_or(-1)
}

/// # Safety
/// - `reg` must point to initialized `VlinkExtRegistry` (or NULL).
#[no_mangle]
pub unsafe extern "C" fn vlink_ext_negotiate(reg: *const VlinkExtRegistry, peer_ext_mask: u32) -> u32 {
    catch_unwind(|| {
        if reg.is_null() {
            return 0;
        }
        // SAFETY: `reg` is non-NULL readable `VlinkExtRegistry`.
        unsafe { (*reg).local_mask & peer_ext_mask }
    })
    .unwrap_or(0)
}

/// # Safety
/// - `reg` must point to initialized `VlinkExtRegistry`; `payload` must have `len` readable bytes if `len > 0`.
#[no_mangle]
pub unsafe extern "C" fn vlink_ext_dispatch(
    reg: *const VlinkExtRegistry,
    active_mask: u32,
    msg_type: u8,
    payload: *const u8,
    len: usize,
) -> c_int {
    catch_unwind(|| {
        if reg.is_null() || ext::is_reserved_type(msg_type) || (len > 0 && payload.is_null()) {
            return -1;
        }
        // Copy handler + ctx and drop `&*reg` BEFORE invoking external C callback (re-entrancy safe!).
        let matched = {
            // SAFETY: `reg` is non-NULL readable `VlinkExtRegistry`.
            let r = unsafe { &*reg };
            let mut found = None;
            for e in &r.entries {
                if e.used == 0 || msg_type < e.min_type || msg_type > e.max_type {
                    continue;
                }
                if e.cap_bit != 0 && (active_mask & e.cap_bit) == 0 {
                    return -1;
                }
                if let Some(cb) = e.handler {
                    found = Some((cb, e.ctx));
                    break;
                }
            }
            found
        };
        if let Some((cb, ctx)) = matched {
            // SAFETY: `&*reg` has been dropped; caller registered valid C callback `cb` and `ctx`.
            return unsafe { cb(ctx, msg_type, payload, len) };
        }
        -1
    })
    .unwrap_or(-1)
}

/// # Safety
/// - `buf` (`cap` bytes), `offset` (valid `usize`), `val` (`len` bytes if `len > 0`).
#[no_mangle]
pub unsafe extern "C" fn vlink_ext_tlv_write(
    buf: *mut u8,
    cap: usize,
    offset: *mut usize,
    tag: u16,
    val: *const c_void,
    len: u16,
) -> c_int {
    catch_unwind(|| {
        if buf.is_null() || offset.is_null() || (len > 0 && val.is_null()) {
            return -1;
        }
        // SAFETY: `offset` is non-NULL readable `usize`.
        let off = unsafe { ptr::read_unaligned(offset) };
        let need = 4usize.saturating_add(usize::from(len));
        if off > cap || need > cap - off {
            return -1;
        }
        let mut hdr = [0u8; 4];
        hdr[..2].copy_from_slice(&tag.to_be_bytes());
        hdr[2..4].copy_from_slice(&len.to_be_bytes());
        // SAFETY: `off + need <= cap`, so `buf.add(off)` has `need` writable bytes.
        unsafe {
            ptr::copy_nonoverlapping(hdr.as_ptr(), buf.add(off), 4);
            if len > 0 {
                ptr::copy_nonoverlapping(val.cast::<u8>(), buf.add(off + 4), usize::from(len));
            }
            ptr::write_unaligned(offset, off + need);
        }
        0
    })
    .unwrap_or(-1)
}

/// # Safety
/// - `buf` (`len` bytes), `offset`, `out_tag`, `out_val`, `out_len` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn vlink_ext_tlv_read(
    buf: *const u8,
    len: usize,
    offset: *mut usize,
    out_tag: *mut u16,
    out_val: *mut *const u8,
    out_len: *mut u16,
) -> c_int {
    catch_unwind(|| {
        if buf.is_null() || offset.is_null() || out_tag.is_null() || out_val.is_null() || out_len.is_null() {
            return -1;
        }
        // SAFETY: `offset` is non-NULL readable `usize`.
        let off = unsafe { ptr::read_unaligned(offset) };
        if off >= len || len - off < 4 {
            return -1;
        }
        // SAFETY: `buf` is non-NULL with `len` readable bytes.
        let bytes = unsafe { slice::from_raw_parts(buf, len) };
        let tag = u16::from_be_bytes([bytes[off], bytes[off + 1]]);
        let vlen = u16::from_be_bytes([bytes[off + 2], bytes[off + 3]]);
        if usize::from(vlen) > len - off - 4 {
            return -1;
        }
        // SAFETY: Output pointers are non-NULL and `off + 4 <= len`.
        unsafe {
            ptr::write_unaligned(out_tag, tag);
            ptr::write_unaligned(out_len, vlen);
            ptr::write_unaligned(out_val, buf.add(off + 4));
            ptr::write_unaligned(offset, off + 4 + usize::from(vlen));
        }
        0 // Item read (matches C vlink_ext_tlv_read)
    })
    .unwrap_or(-1)
}
