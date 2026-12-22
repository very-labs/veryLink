//! Drop-in C ABI for `modules/path_race/include/vlink_path_race.h`.

use core::ffi::c_int;
use std::panic::catch_unwind;
use std::ptr;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VlinkPathCand {
    pub used: c_int,
    pub probed: c_int,
    pub id: u32,
    pub tier: c_int,
    pub reachable: c_int,
    pub ema_rtt_ms: u32,
    pub loss_permille: u16,
    pub score: u32,
    pub consecutive_wins: u8,
    pub last_probe_ms: u64,
    pub last_ok_ms: u64,
}

#[repr(C)]
#[derive(Debug)]
pub struct VlinkPathRace {
    pub cands: [VlinkPathCand; 16],
    pub active_primary_id: u32,
    pub active_bulk_id: u32,
    pub last_good_id: u32,
    pub last_switch_ms: u64,
    pub bulk_idle_active: c_int,
    pub bulk_idle_since_ms: u64,
    pub cooldown_ms: u32,
    pub bulk_idle_ms: u32,
    pub probe_stale_ms: u32,
}

fn compute_score(c: &VlinkPathCand) -> u32 {
    if c.probed == 0 || c.reachable == 0 {
        return 0;
    }
    let base: u32 = match c.tier {
        0 => 1000,
        1 => 820,
        2 => 650,
        3 => 580,
        _ => 400,
    };
    let rtt_pen = c.ema_rtt_ms.min(500);
    let loss_pen = u32::from(c.loss_permille) * 2;
    base.saturating_sub(rtt_pen + loss_pen).max(1)
}

fn cand_beats(c: &VlinkPathCand, cur: &VlinkPathCand) -> bool {
    if cur.reachable == 0 {
        return true;
    }
    let tier_up = c.tier < cur.tier && c.loss_permille <= 20;
    let rtt_better = cur.ema_rtt_ms > 0
        && u64::from(c.ema_rtt_ms) + 15 <= u64::from(cur.ema_rtt_ms)
        && u64::from(c.ema_rtt_ms) * 4 <= u64::from(cur.ema_rtt_ms) * 3;
    c.score >= cur.score.saturating_add(20) && (tier_up || rtt_better)
}

fn is_fresh(r: &VlinkPathRace, c: &VlinkPathCand, now_ms: u64) -> bool {
    c.used != 0 && c.probed != 0 && c.reachable != 0 && now_ms >= c.last_ok_ms && (now_ms - c.last_ok_ms) <= u64::from(r.probe_stale_ms)
}

/// # Safety
/// - `r` must point to writable `VlinkPathRace` (or NULL).
#[no_mangle]
pub unsafe extern "C" fn vlink_path_race_init(r: *mut VlinkPathRace) {
    let _ = catch_unwind(|| {
        if r.is_null() {
            return;
        }
        // SAFETY: `r` is non-NULL writable `VlinkPathRace`.
        unsafe {
            ptr::write_bytes(r, 0, 1);
            (*r).cooldown_ms = 15_000;
            (*r).bulk_idle_ms = 60_000;
            (*r).probe_stale_ms = 30_000;
        }
    });
}

/// # Safety
/// - `r` must point to initialized `VlinkPathRace`.
#[no_mangle]
pub unsafe extern "C" fn vlink_path_race_add(r: *mut VlinkPathRace, id: u32, tier: c_int) -> c_int {
    catch_unwind(|| {
        if r.is_null() || id == 0 || !(0..=3).contains(&tier) {
            return -1;
        }
        // SAFETY: `r` is non-NULL valid `VlinkPathRace`.
        let st = unsafe { &mut *r };
        let mut slot = None;
        for (i, c) in st.cands.iter().enumerate() {
            if c.used != 0 && c.id == id {
                return -1;
            }
            if c.used == 0 && slot.is_none() {
                slot = Some(i);
            }
        }
        let Some(idx) = slot else { return -1 };
        st.cands[idx] = VlinkPathCand {
            used: 1, probed: 0, id, tier, reachable: 0, ema_rtt_ms: 0,
            loss_permille: 0, score: 0, consecutive_wins: 0, last_probe_ms: 0, last_ok_ms: 0,
        };
        0
    })
    .unwrap_or(-1)
}

/// # Safety
/// - `r` must point to initialized `VlinkPathRace`.
#[no_mangle]
pub unsafe extern "C" fn vlink_path_race_remove(r: *mut VlinkPathRace, id: u32) -> c_int {
    catch_unwind(|| {
        if r.is_null() || id == 0 {
            return -1;
        }
        // SAFETY: `r` is non-NULL valid `VlinkPathRace`.
        let st = unsafe { &mut *r };
        for c in &mut st.cands {
            if c.used != 0 && c.id == id {
                c.used = 0;
                if st.active_primary_id == id { st.active_primary_id = 0; }
                if st.active_bulk_id == id { st.active_bulk_id = 0; st.bulk_idle_active = 0; }
                if st.last_good_id == id { st.last_good_id = 0; }
                return 0;
            }
        }
        -1
    })
    .unwrap_or(-1)
}

/// # Safety
/// - `r` must point to initialized `VlinkPathRace`; `out_ids` must hold `max_out` `u32` elements.
#[no_mangle]
pub unsafe extern "C" fn vlink_path_race_first_wave(
    r: *const VlinkPathRace,
    on_wifi: c_int,
    out_ids: *mut u32,
    max_out: usize,
) -> usize {
    catch_unwind(|| {
        if r.is_null() || out_ids.is_null() || max_out == 0 {
            return 0;
        }
        // SAFETY: `r` is non-NULL readable `VlinkPathRace`.
        let st = unsafe { &*r };
        let mut out = Vec::with_capacity(max_out.min(16));
        let mut push = |id: u32| {
            if out.len() < max_out && !out.contains(&id) {
                out.push(id);
            }
        };
        if on_wifi != 0 {
            for c in &st.cands {
                if c.used != 0 && c.tier == 0 { push(c.id); }
            }
        }
        if st.last_good_id != 0 {
            if let Some(c) = st.cands.iter().find(|c| c.used != 0 && c.id == st.last_good_id) {
                if on_wifi != 0 || c.tier != 0 { push(c.id); }
            }
        }
        for tier in [2, 1, 3] {
            for c in &st.cands {
                if c.used != 0 && c.tier == tier { push(c.id); }
            }
        }
        // SAFETY: `out_ids` has `max_out >= out.len()` writable `u32` slots.
        unsafe { ptr::copy_nonoverlapping(out.as_ptr(), out_ids, out.len()) };
        out.len()
    })
    .unwrap_or(0)
}

fn set_active_inner(st: &mut VlinkPathRace, id: u32, now_ms: u64) {
    if !st.cands.iter().any(|c| c.used != 0 && c.id == id) {
        return;
    }
    st.active_primary_id = id;
    st.last_good_id = id;
    st.last_switch_ms = now_ms;
    if st.active_bulk_id == id {
        st.active_bulk_id = 0;
        st.bulk_idle_active = 0;
    }
    for c in &mut st.cands {
        c.consecutive_wins = 0;
    }
}

/// # Safety
/// - `r` must point to initialized `VlinkPathRace`.
#[no_mangle]
pub unsafe extern "C" fn vlink_path_race_set_active(r: *mut VlinkPathRace, id: u32, now_ms: u64) {
    let _ = catch_unwind(|| {
        if r.is_null() || id == 0 {
            return;
        }
        // SAFETY: `r` is non-NULL valid `VlinkPathRace`.
        let st = unsafe { &mut *r };
        set_active_inner(st, id, now_ms);
    });
}

/// # Safety
/// - `r` must point to initialized `VlinkPathRace`.
#[no_mangle]
pub unsafe extern "C" fn vlink_path_race_record_probe(
    r: *mut VlinkPathRace,
    id: u32,
    ok: c_int,
    rtt_ms: u32,
    loss_permille: u16,
    now_ms: u64,
) -> c_int {
    catch_unwind(|| {
        if r.is_null() || id == 0 {
            return -1;
        }
        // SAFETY: `r` is non-NULL valid `VlinkPathRace`.
        let st = unsafe { &mut *r };
        let Some(idx) = st.cands.iter().position(|c| c.used != 0 && c.id == id) else { return -1 };
        {
            let c = &mut st.cands[idx];
            c.probed = 1;
            c.last_probe_ms = now_ms;
            if ok == 0 {
                c.reachable = 0;
                c.loss_permille = 1000;
                c.score = 0;
                c.consecutive_wins = 0;
                return 0;
            }
            c.reachable = 1;
            c.last_ok_ms = now_ms;
            c.loss_permille = loss_permille.min(1000);
            let clamped = rtt_ms.min(60_000);
            c.ema_rtt_ms = if c.ema_rtt_ms == 0 { clamped } else { ((u64::from(c.ema_rtt_ms) * 3 + u64::from(clamped)) / 4) as u32 };
            c.score = compute_score(c);
        }
        if st.active_primary_id == id {
            let cur = st.cands[idx];
            for other in &mut st.cands {
                if other.used != 0 && other.id != id && !cand_beats(other, &cur) {
                    other.consecutive_wins = 0;
                }
            }
        } else if st.active_primary_id != 0 {
            if let Some(cur) = st.cands.iter().find(|c| c.used != 0 && c.id == st.active_primary_id).copied() {
                let c = &mut st.cands[idx];
                if cand_beats(c, &cur) {
                    c.consecutive_wins = c.consecutive_wins.saturating_add(1);
                } else {
                    c.consecutive_wins = 0;
                }
            }
        }
        0
    })
    .unwrap_or(-1)
}

/// # Safety
/// - `r` must point to initialized `VlinkPathRace`; optional `out_target_id`.
#[no_mangle]
pub unsafe extern "C" fn vlink_path_race_evaluate(
    r: *mut VlinkPathRace,
    now_ms: u64,
    bulk_active_streams: u32,
    out_target_id: *mut u32,
) -> c_int {
    catch_unwind(|| {
        if r.is_null() {
            return 0;
        }
        // SAFETY: `r` is non-NULL valid `VlinkPathRace`.
        let st = unsafe { &mut *r };
        let cur = st.cands.iter().find(|c| c.used != 0 && c.id == st.active_primary_id).copied();
        let cur_down = cur.is_none_or(|c| !is_fresh(st, &c, now_ms));
        let cooldown_ok = now_ms >= st.last_switch_ms && (now_ms - st.last_switch_ms) >= u64::from(st.cooldown_ms);

        if cur_down || cooldown_ok {
            let winner = st.cands.iter()
                .filter(|c| is_fresh(st, c, now_ms) && c.id != st.active_primary_id)
                .filter(|c| cur_down || (c.consecutive_wins >= 2 && cur.is_some_and(|p| cand_beats(c, &p))))
                .max_by_key(|c| c.score)
                .map(|c| c.id);
            if let Some(wid) = winner {
                set_active_inner(st, wid, now_ms);
                if !out_target_id.is_null() {
                    // SAFETY: `out_target_id` is non-NULL writable `u32`.
                    unsafe { ptr::write_unaligned(out_target_id, wid) };
                }
                return 1; // SWITCH_PRIMARY
            }
        }

        if st.active_bulk_id != 0 {
            let bid = st.active_bulk_id;
            let healthy = st.cands.iter().find(|c| c.used != 0 && c.id == bid)
                .is_some_and(|c| is_fresh(st, c, now_ms) && c.loss_permille <= 30 && c.id != st.active_primary_id);
            if !healthy {
                st.active_bulk_id = 0;
                st.bulk_idle_active = 0;
                if !out_target_id.is_null() {
                    // SAFETY: `out_target_id` is non-NULL writable `u32`.
                    unsafe { ptr::write_unaligned(out_target_id, bid) };
                }
                return 3; // DEACTIVATE_BULK
            }
        }

        if bulk_active_streams >= 2 {
            st.bulk_idle_active = 0;
            if st.active_bulk_id == 0 {
                let best_bulk = st.cands.iter()
                    .filter(|c| is_fresh(st, c, now_ms) && c.id != st.active_primary_id && c.loss_permille <= 30)
                    .filter(|c| c.tier == 1 || c.tier == 3)
                    .max_by_key(|c| c.score)
                    .map(|c| c.id);
                if let Some(bid) = best_bulk {
                    st.active_bulk_id = bid;
                    if !out_target_id.is_null() {
                        // SAFETY: `out_target_id` is non-NULL writable `u32`.
                        unsafe { ptr::write_unaligned(out_target_id, bid) };
                    }
                    return 2; // ACTIVATE_BULK
                }
            }
        } else if st.active_bulk_id != 0 {
            if st.bulk_idle_active == 0 {
                st.bulk_idle_active = 1;
                st.bulk_idle_since_ms = now_ms;
            } else if now_ms >= st.bulk_idle_since_ms && (now_ms - st.bulk_idle_since_ms) >= u64::from(st.bulk_idle_ms) {
                let bid = st.active_bulk_id;
                st.active_bulk_id = 0;
                st.bulk_idle_active = 0;
                if !out_target_id.is_null() {
                    // SAFETY: `out_target_id` is non-NULL writable `u32`.
                    unsafe { ptr::write_unaligned(out_target_id, bid) };
                }
                return 3; // DEACTIVATE_BULK
            }
        }
        0
    })
    .unwrap_or(0)
}
