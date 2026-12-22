//! Drop-in C ABI for `modules/rt_input/include/vlink_rt_input.h`.

use core::ffi::{c_int, c_void};
use std::panic::catch_unwind;
use std::ptr;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VlinkRtAudioFrame {
    pub capture_us: u64,
    pub seq: u32,
    pub samples: u16,
    pub pcm: [i16; 320],
}

#[repr(C)]
#[derive(Debug)]
pub struct VlinkRtAudioQueue {
    pub ring: [VlinkRtAudioFrame; 64],
    pub head: u32,
    pub count: u32,
    pub next_seq: u32,
    pub dropped_frames: u64,
    pub max_age_us: u64,
    pub target_age_us: u64,
}

#[repr(C)]
#[derive(Debug)]
pub struct VlinkRtPointer {
    pub x_total: i64,
    pub y_total: i64,
    pub last_move_ms: u64,
    pub tail_stage: u8,
}

#[repr(C)]
#[derive(Debug)]
pub struct VlinkInputGuard {
    pub keys_bitmap: [u64; 4],
    pub modifiers: u8,
    pub mouse_buttons: u8,
}

pub type VlinkReleaseKeyFn = Option<unsafe extern "C" fn(*mut c_void, u8)>;
pub type VlinkReleaseModFn = Option<unsafe extern "C" fn(*mut c_void, u8)>;
pub type VlinkReleaseBtnFn = Option<unsafe extern "C" fn(*mut c_void, u8)>;

/// # Safety
/// - `q` must point to writable `VlinkRtAudioQueue` (or NULL).
#[no_mangle]
pub unsafe extern "C" fn vlink_rt_audio_init(q: *mut VlinkRtAudioQueue, max_age_us: u64, target_age_us: u64) {
    let _ = catch_unwind(|| {
        if q.is_null() {
            return;
        }
        let max_a = if max_age_us == 0 { 1_000_000 } else { max_age_us };
        let tgt_a = if target_age_us > 0 && target_age_us < max_a { target_age_us } else { max_a / 2 };
        // SAFETY: `q` is non-NULL writable `VlinkRtAudioQueue`.
        unsafe {
            ptr::write_bytes(q, 0, 1);
            (*q).max_age_us = max_a;
            (*q).target_age_us = tgt_a;
        }
    });
}

/// # Safety
/// - `q` must point to initialized `VlinkRtAudioQueue`; `pcm` must hold `samples` `i16` values.
#[no_mangle]
pub unsafe extern "C" fn vlink_rt_audio_push(
    q: *mut VlinkRtAudioQueue,
    capture_us: u64,
    pcm: *const i16,
    samples: u16,
) -> c_int {
    catch_unwind(|| {
        if q.is_null() || pcm.is_null() || samples == 0 || samples > 320 {
            return -1;
        }
        // SAFETY: `q` is non-NULL valid `VlinkRtAudioQueue`.
        let st = unsafe { &mut *q };
        if st.count > 0 {
            let oldest = st.ring[(st.head as usize) % 64].capture_us;
            if capture_us >= oldest && (capture_us - oldest) > st.max_age_us {
                while st.count > 0 {
                    let o = st.ring[(st.head as usize) % 64].capture_us;
                    if o >= capture_us || (capture_us - o) <= st.target_age_us {
                        break;
                    }
                    st.head = (st.head + 1) % 64;
                    st.count -= 1;
                    st.dropped_frames += 1;
                }
            }
        }
        if st.count == 64 {
            st.head = (st.head + 1) % 64;
            st.count -= 1;
            st.dropped_frames += 1;
        }
        let idx = ((st.head + st.count) as usize) % 64;
        let slot = &mut st.ring[idx];
        slot.capture_us = capture_us;
        slot.seq = st.next_seq;
        st.next_seq = st.next_seq.wrapping_add(1);
        slot.samples = samples;
        // SAFETY: `pcm` has `samples <= 320` readable `i16` values; `slot.pcm` has 320 writable slots.
        unsafe { ptr::copy_nonoverlapping(pcm, slot.pcm.as_mut_ptr(), usize::from(samples)) };
        st.count += 1;
        0
    })
    .unwrap_or(-1)
}

/// # Safety
/// - `q` must point to initialized `VlinkRtAudioQueue`; `out` must point to writable `VlinkRtAudioFrame`.
#[no_mangle]
pub unsafe extern "C" fn vlink_rt_audio_pop(q: *mut VlinkRtAudioQueue, out: *mut VlinkRtAudioFrame) -> c_int {
    catch_unwind(|| {
        if q.is_null() || out.is_null() {
            return 0;
        }
        // SAFETY: `q` is non-NULL valid `VlinkRtAudioQueue`.
        let st = unsafe { &mut *q };
        if st.count == 0 {
            return 0;
        }
        let frame = st.ring[(st.head as usize) % 64];
        st.head = (st.head + 1) % 64;
        st.count -= 1;
        // SAFETY: `out` is non-NULL writable `VlinkRtAudioFrame`.
        unsafe { ptr::write(out, frame) };
        1
    })
    .unwrap_or(0)
}

/// # Safety
/// - `p` must point to writable `VlinkRtPointer` (or NULL).
#[no_mangle]
pub unsafe extern "C" fn vlink_rt_pointer_init(p: *mut VlinkRtPointer) {
    let _ = catch_unwind(|| {
        if !p.is_null() {
            // SAFETY: `p` is non-NULL writable `VlinkRtPointer`.
            unsafe { ptr::write_bytes(p, 0, 1) };
        }
    });
}

/// # Safety
/// - `p` must point to initialized `VlinkRtPointer` (or NULL).
#[no_mangle]
pub unsafe extern "C" fn vlink_rt_pointer_add(p: *mut VlinkRtPointer, dx: i32, dy: i32, now_ms: u64) {
    let _ = catch_unwind(|| {
        if p.is_null() {
            return;
        }
        // SAFETY: `p` is non-NULL valid `VlinkRtPointer`.
        let st = unsafe { &mut *p };
        st.x_total = st.x_total.saturating_add(i64::from(dx));
        st.y_total = st.y_total.saturating_add(i64::from(dy));
        st.last_move_ms = now_ms;
        st.tail_stage = 1;
    });
}

/// # Safety
/// - `p` must point to initialized `VlinkRtPointer`; optional `out_x`, `out_y`.
#[no_mangle]
pub unsafe extern "C" fn vlink_rt_pointer_poll_tail(
    p: *mut VlinkRtPointer,
    now_ms: u64,
    out_x: *mut i64,
    out_y: *mut i64,
) -> c_int {
    catch_unwind(|| {
        if p.is_null() {
            return 0;
        }
        // SAFETY: `p` is non-NULL valid `VlinkRtPointer`.
        let st = unsafe { &mut *p };
        if st.tail_stage == 0 || now_ms < st.last_move_ms {
            return 0;
        }
        let elapsed = now_ms - st.last_move_ms;
        let fire = if st.tail_stage == 1 && elapsed >= 8 {
            st.tail_stage = if elapsed >= 24 { 0 } else { 2 };
            true
        } else if st.tail_stage == 2 && elapsed >= 24 {
            st.tail_stage = 0;
            true
        } else {
            false
        };
        if fire {
            // SAFETY: Optional output pointers checked non-NULL.
            unsafe {
                if !out_x.is_null() { ptr::write_unaligned(out_x, st.x_total); }
                if !out_y.is_null() { ptr::write_unaligned(out_y, st.y_total); }
            }
            1
        } else {
            0
        }
    })
    .unwrap_or(0)
}

/// # Safety
/// - `g` must point to writable `VlinkInputGuard` (or NULL).
#[no_mangle]
pub unsafe extern "C" fn vlink_input_guard_init(g: *mut VlinkInputGuard) {
    let _ = catch_unwind(|| {
        if !g.is_null() {
            // SAFETY: `g` is non-NULL writable `VlinkInputGuard`.
            unsafe { ptr::write_bytes(g, 0, 1) };
        }
    });
}

/// # Safety
/// - `g` must point to initialized `VlinkInputGuard` (or NULL).
#[no_mangle]
pub unsafe extern "C" fn vlink_input_guard_key(g: *mut VlinkInputGuard, keycode: u8, down: c_int) {
    let _ = catch_unwind(|| {
        if g.is_null() { return; }
        // SAFETY: `g` is non-NULL valid `VlinkInputGuard`.
        let st = unsafe { &mut *g };
        let w = usize::from(keycode >> 6);
        let bit = 1u64 << (keycode & 63);
        if down != 0 { st.keys_bitmap[w] |= bit; } else { st.keys_bitmap[w] &= !bit; }
    });
}

/// # Safety
/// - `g` must point to initialized `VlinkInputGuard` (or NULL).
#[no_mangle]
pub unsafe extern "C" fn vlink_input_guard_mod(g: *mut VlinkInputGuard, mod_mask: u8, down: c_int) {
    let _ = catch_unwind(|| {
        if g.is_null() { return; }
        // SAFETY: `g` is non-NULL valid `VlinkInputGuard`.
        let st = unsafe { &mut *g };
        if down != 0 { st.modifiers |= mod_mask; } else { st.modifiers &= !mod_mask; }
    });
}

/// # Safety
/// - `g` must point to initialized `VlinkInputGuard` (or NULL).
#[no_mangle]
pub unsafe extern "C" fn vlink_input_guard_button(g: *mut VlinkInputGuard, btn_mask: u8, down: c_int) {
    let _ = catch_unwind(|| {
        if g.is_null() { return; }
        // SAFETY: `g` is non-NULL valid `VlinkInputGuard`.
        let st = unsafe { &mut *g };
        if down != 0 { st.mouse_buttons |= btn_mask; } else { st.mouse_buttons &= !btn_mask; }
    });
}

/// # Safety
/// - `g` must point to initialized `VlinkInputGuard` (or NULL).
#[no_mangle]
pub unsafe extern "C" fn vlink_input_guard_any_held(g: *const VlinkInputGuard) -> c_int {
    catch_unwind(|| {
        if g.is_null() { return 0; }
        // SAFETY: `g` is non-NULL readable `VlinkInputGuard`.
        let st = unsafe { &*g };
        let held = (st.keys_bitmap[0] | st.keys_bitmap[1] | st.keys_bitmap[2] | st.keys_bitmap[3]) != 0
            || st.modifiers != 0
            || st.mouse_buttons != 0;
        if held { 1 } else { 0 }
    })
    .unwrap_or(0)
}

/// # Safety
/// - `g` must point to initialized `VlinkInputGuard`; callbacks must be valid C functions accepting `ctx`.
#[no_mangle]
pub unsafe extern "C" fn vlink_input_guard_release_all(
    g: *mut VlinkInputGuard,
    ctx: *mut c_void,
    on_key: VlinkReleaseKeyFn,
    on_mod: VlinkReleaseModFn,
    on_btn: VlinkReleaseBtnFn,
) -> u32 {
    catch_unwind(|| {
        if g.is_null() { return 0; }
        // Snapshot & clear state BEFORE invoking any external C callback (zero re-entrant &mut aliasing!).
        let (keys, mods, btns) = {
            // SAFETY: `g` is non-NULL valid `VlinkInputGuard`.
            let st = unsafe { &mut *g };
            (
                std::mem::take(&mut st.keys_bitmap),
                std::mem::take(&mut st.modifiers),
                std::mem::take(&mut st.mouse_buttons),
            )
        };
        let mut count = 0u32;
        for (w, mut bits) in keys.into_iter().enumerate() {
            while bits != 0 {
                let b = bits.trailing_zeros() as u8;
                bits &= bits - 1;
                if let Some(cb) = on_key {
                    // SAFETY: `&mut *g` dropped; caller supplied valid C callback `on_key` + `ctx`.
                    unsafe { cb(ctx, ((w as u8) << 6) | b) };
                }
                count += 1;
            }
        }
        if mods != 0 {
            if let Some(cb) = on_mod {
                // SAFETY: `&mut *g` dropped; caller supplied valid C callback `on_mod` + `ctx`.
                unsafe { cb(ctx, mods) };
            }
            count += 1;
        }
        if btns != 0 {
            if let Some(cb) = on_btn {
                // SAFETY: `&mut *g` dropped; caller supplied valid C callback `on_btn` + `ctx`.
                unsafe { cb(ctx, btns) };
            }
            count += 1;
        }
        count
    })
    .unwrap_or(0)
}
