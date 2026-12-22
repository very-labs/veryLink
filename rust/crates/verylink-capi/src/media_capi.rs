//! Drop-in C ABI for `modules/media/include/vlink_media_strategy.h`.

use core::ffi::{c_char, c_int, c_void};
use std::panic::catch_unwind;
use std::ptr;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VlinkMediaTelemetry {
    pub tx_queued_bytes: u64,
    pub srtt_ms: u32,
    pub loss_permille: u16,
    pub max_dgram_bytes: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VlinkMediaFrameMeta {
    pub frame_id: u64,
    pub pts_us: u64,
    pub capture_ms: u64,
    pub payload_len: u32,
    pub ttl_ms: u32,
    pub is_config: u8,
    pub is_keyframe: u8,
}

pub type VlinkMediaPliFn = Option<unsafe extern "C" fn(*mut c_void, u64)>;

#[repr(C)]
#[derive(Debug)]
pub struct VlinkGopStrategy {
    pub max_queue_bytes: u64,
    pub default_ttl_ms: u32,
    pub pli_interval_ms: u32,
    pub awaiting_idr: c_int,
    pub pli_sent_once: c_int,
    pub last_pli_ms: u64,
    pub frames_sent: u64,
    pub frames_dropped: u64,
    pub pli_requests: u64,
    pub on_pli: VlinkMediaPliFn,
    pub pli_ctx: *mut c_void,
}

#[repr(C)]
pub struct VlinkMediaStrategyOps {
    pub name: *const c_char,
    pub decide: unsafe extern "C" fn(*mut c_void, *const VlinkMediaFrameMeta, *const VlinkMediaTelemetry, u64) -> c_int,
    pub reset: unsafe extern "C" fn(*mut c_void),
}

// SAFETY: `VlinkMediaStrategyOps` holds only immutable static C string & pure function pointers.
unsafe impl Sync for VlinkMediaStrategyOps {}

impl std::fmt::Debug for VlinkMediaStrategyOps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VlinkMediaStrategyOps(gop-semi-reliable)")
    }
}

/// # Safety
/// - `s` must point to writable `VlinkGopStrategy` (or NULL).
#[no_mangle]
pub unsafe extern "C" fn vlink_gop_strategy_init(
    s: *mut VlinkGopStrategy,
    max_queue_bytes: u64,
    default_ttl_ms: u32,
    pli_interval_ms: u32,
    on_pli: VlinkMediaPliFn,
    pli_ctx: *mut c_void,
) {
    let _ = catch_unwind(|| {
        if s.is_null() {
            return;
        }
        let val = VlinkGopStrategy {
            max_queue_bytes: if max_queue_bytes == 0 { 256 * 1024 } else { max_queue_bytes },
            default_ttl_ms: if default_ttl_ms == 0 { 150 } else { default_ttl_ms },
            pli_interval_ms: if pli_interval_ms == 0 { 500 } else { pli_interval_ms },
            awaiting_idr: 0,
            pli_sent_once: 0,
            last_pli_ms: 0,
            frames_sent: 0,
            frames_dropped: 0,
            pli_requests: 0,
            on_pli,
            pli_ctx,
        };
        // SAFETY: `s` is non-NULL writable `VlinkGopStrategy`.
        unsafe { ptr::write(s, val) };
    });
}

fn take_pli_callback(s: &mut VlinkGopStrategy, now_ms: u64) -> Option<(unsafe extern "C" fn(*mut c_void, u64), *mut c_void)> {
    let should = s.pli_sent_once == 0 || (now_ms >= s.last_pli_ms && (now_ms - s.last_pli_ms) >= u64::from(s.pli_interval_ms));
    if should {
        s.pli_sent_once = 1;
        s.last_pli_ms = now_ms;
        s.pli_requests = s.pli_requests.wrapping_add(1);
        return s.on_pli.map(|cb| (cb, s.pli_ctx));
    }
    None
}

/// # Safety
/// - `s` must point to an initialized `VlinkGopStrategy`, `meta` to valid `VlinkMediaFrameMeta`, optional `tel`.
#[no_mangle]
pub unsafe extern "C" fn vlink_gop_strategy_decide(
    s: *mut VlinkGopStrategy,
    meta: *const VlinkMediaFrameMeta,
    tel: *const VlinkMediaTelemetry,
    now_ms: u64,
) -> c_int {
    catch_unwind(|| {
        if s.is_null() || meta.is_null() {
            return 2; // DROP_WAIT_IDR
        }
        // SAFETY: Non-NULL valid meta guaranteed by caller.
        let m = unsafe { *meta };
        // SAFETY: Optional `tel` dereferenced only when non-NULL.
        let t = if tel.is_null() { None } else { Some(unsafe { *tel }) };

        let (decision, pli_cb) = {
            // SAFETY: Non-NULL valid `s` guaranteed by caller; mutable borrow ends before any C callback runs!
            let st = unsafe { &mut *s };
            if m.is_config != 0 {
                st.frames_sent += 1;
                (0, None)
            } else {
                let ttl = if m.ttl_ms == 0 { st.default_ttl_ms } else { m.ttl_ms };
                let expired = now_ms >= m.capture_ms && (now_ms - m.capture_ms) > u64::from(ttl);
                let congested = t.is_some_and(|x| x.tx_queued_bytes > st.max_queue_bytes);

                if m.is_keyframe != 0 {
                    if expired && congested {
                        st.awaiting_idr = 1;
                        st.frames_dropped += 1;
                        (2, take_pli_callback(st, now_ms))
                    } else {
                        st.awaiting_idr = 0;
                        st.frames_sent += 1;
                        (0, None)
                    }
                } else if st.awaiting_idr != 0 || expired || congested {
                    st.awaiting_idr = 1;
                    st.frames_dropped += 1;
                    (2, take_pli_callback(st, now_ms))
                } else {
                    st.frames_sent += 1;
                    let dec = if t.is_some_and(|x| x.max_dgram_bytes > 0 && m.payload_len <= x.max_dgram_bytes) { 1 } else { 0 };
                    (dec, None)
                }
            }
        };
        if let Some((cb, ctx)) = pli_cb {
            // SAFETY: `&mut *s` has been dropped; caller registered valid C callback `cb` and `ctx`.
            unsafe { cb(ctx, now_ms) };
        }
        decision
    })
    .unwrap_or(2)
}

unsafe extern "C" fn ops_decide(
    state: *mut c_void,
    meta: *const VlinkMediaFrameMeta,
    tel: *const VlinkMediaTelemetry,
    now_ms: u64,
) -> c_int {
    // SAFETY: Caller passes `VlinkGopStrategy*` as `state`.
    unsafe { vlink_gop_strategy_decide(state.cast(), meta, tel, now_ms) }
}

unsafe extern "C" fn ops_reset(state: *mut c_void) {
    let _ = catch_unwind(|| {
        if !state.is_null() {
            // SAFETY: Caller passes `VlinkGopStrategy*` as `state`.
            let st = unsafe { &mut *state.cast::<VlinkGopStrategy>() };
            st.awaiting_idr = 0;
            st.pli_sent_once = 0;
            st.last_pli_ms = 0;
        }
    });
}

static GOP_OPS: VlinkMediaStrategyOps = VlinkMediaStrategyOps {
    name: c"gop-semi-reliable".as_ptr(),
    decide: ops_decide,
    reset: ops_reset,
};

#[no_mangle]
pub extern "C" fn vlink_gop_strategy_ops() -> *const VlinkMediaStrategyOps {
    &GOP_OPS
}
