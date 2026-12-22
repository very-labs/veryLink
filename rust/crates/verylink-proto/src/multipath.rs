//! Pure-safe (`#![forbid(unsafe_code)]`) Three-Mode Multipath Bonding Scheduler (`docs/36`),
//! aligned 1:1 with `modules/multipath/include/vlink_multipath.h` & `src/path/multipath.c`.

pub const MP_MAX_PATHS: usize = 4;
pub const MP_DEDUP_WINDOW: u32 = 256;
const DEFAULT_BW_BPS: u64 = 1_048_576; // 1 MiB/s
const MAX_BW_BPS: u64 = 10_000_000_000; // 10 GB/s

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MpMode {
    MainBackup,
    Redundant,
    EcfStream,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct MpPath {
    pub active: bool,
    pub healthy: bool,
    pub path_id: u32,
    pub tier: u8,
    pub srtt_ms: u32,
    pub loss_permille: u32,
    pub bw_bps: u64,
    pub inflight_bytes: u64,
    pub active_streams: u32,
    pub update_gen: u64,
}

#[derive(Debug)]
pub struct MpScheduler {
    pub mode: MpMode,
    paths: [MpPath; MP_MAX_PATHS],
    primary_idx: Option<usize>,
    pub max_loss_permille: u32,
    pub failover_rtt_ms: u32,
    promote_wins: u8,
    promote_watch_cur: bool,
    promote_cand_idx: Option<usize>,
    telemetry_gen: u64,
    last_promote_gen: u64,
}

impl MpScheduler {
    pub fn new(mode: MpMode) -> Self {
        Self {
            mode,
            paths: [MpPath::default(); MP_MAX_PATHS],
            primary_idx: None,
            max_loss_permille: 150,
            failover_rtt_ms: 400,
            promote_wins: 0,
            promote_watch_cur: false,
            promote_cand_idx: None,
            telemetry_gen: 0,
            last_promote_gen: 0,
        }
    }

    fn find_idx(&self, path_id: u32) -> Option<usize> {
        self.paths.iter().position(|p| p.active && p.path_id == path_id)
    }

    fn path_usable(&self, p: &MpPath) -> bool {
        p.active && p.healthy && p.loss_permille <= self.max_loss_permille
    }

    pub fn update_path(
        &mut self,
        path_id: u32,
        tier: u8,
        healthy: bool,
        srtt_ms: u32,
        loss_permille: u32,
        bw_bps: u64,
    ) -> bool {
        if path_id == 0 {
            return false;
        }
        let idx = match self.find_idx(path_id) {
            Some(i) => i,
            None => match self.paths.iter().position(|p| !p.active) {
                Some(i) => {
                    self.paths[i] = MpPath { active: true, path_id, ..MpPath::default() };
                    i
                }
                None => return false,
            },
        };
        let p = &mut self.paths[idx];
        p.tier = tier;
        p.healthy = healthy;
        p.srtt_ms = srtt_ms.max(1);
        p.loss_permille = loss_permille.min(1000);
        p.bw_bps = if bw_bps == 0 {
            if p.bw_bps > 0 { p.bw_bps } else { DEFAULT_BW_BPS }
        } else {
            bw_bps.min(MAX_BW_BPS)
        };
        self.telemetry_gen = self.telemetry_gen.wrapping_add(1);
        p.update_gen = self.telemetry_gen;
        true
    }

    pub fn remove_path(&mut self, path_id: u32) {
        if let Some(idx) = self.find_idx(path_id) {
            self.paths[idx] = MpPath::default();
            if self.primary_idx == Some(idx) {
                self.primary_idx = None;
                self.promote_cand_idx = None;
                self.promote_wins = 0;
                self.promote_watch_cur = false;
            } else if self.promote_cand_idx == Some(idx) {
                self.promote_cand_idx = None;
                self.promote_wins = 0;
                self.promote_watch_cur = false;
            }
        }
    }

    fn ecf_finish_ms(p: &MpPath, add_bytes: u64) -> u64 {
        let raw_bw = if p.bw_bps > 0 { p.bw_bps.min(MAX_BW_BPS) } else { DEFAULT_BW_BPS };
        let keep = if p.loss_permille >= 999 { 1u64 } else { u64::from(1000 - p.loss_permille) };
        let bw = ((raw_bw / 1000) * keep + ((raw_bw % 1000) * keep) / 1000).max(1);
        let total = p.inflight_bytes.saturating_add(add_bytes);
        let whole_sec = total / bw;
        let rem_bytes = total % bw;
        let tx_ms = whole_sec.saturating_mul(1000).saturating_add((rem_bytes * 1000) / bw);
        tx_ms.saturating_add(u64::from(p.srtt_ms))
    }

    fn is_better_primary(&self, a: &MpPath, b: &MpPath) -> bool {
        let a_deg = a.loss_permille > self.max_loss_permille || a.srtt_ms >= self.failover_rtt_ms;
        let b_deg = b.loss_permille > self.max_loss_permille || b.srtt_ms >= self.failover_rtt_ms;
        if a_deg != b_deg {
            return !a_deg;
        }
        if a_deg && b_deg && a.loss_permille != b.loss_permille {
            return a.loss_permille < b.loss_permille;
        }
        if a.tier != b.tier { a.tier < b.tier } else { a.srtt_ms < b.srtt_ms }
    }

    pub fn select(&mut self, est_bytes: u64) -> Vec<u32> {
        let mut usable: Vec<usize> = (0..MP_MAX_PATHS)
            .filter(|&i| self.path_usable(&self.paths[i]))
            .collect();
        if usable.is_empty() {
            usable = (0..MP_MAX_PATHS)
                .filter(|&i| self.paths[i].active && self.paths[i].healthy)
                .collect();
        }
        if usable.is_empty() {
            return Vec::new();
        }

        match self.mode {
            MpMode::Redundant => {
                usable.sort_by_key(|&i| self.paths[i].srtt_ms);
                usable.into_iter().map(|i| self.paths[i].path_id).collect()
            }
            MpMode::MainBackup => {
                let mut best = usable[0];
                for &idx in &usable[1..] {
                    if self.is_better_primary(&self.paths[idx], &self.paths[best]) {
                        best = idx;
                    }
                }
                let pri_ok = self.primary_idx.is_some_and(|pi| usable.contains(&pi));
                if !pri_ok {
                    self.primary_idx = Some(best);
                    self.promote_cand_idx = None;
                    self.promote_wins = 0;
                    self.promote_watch_cur = false;
                } else if let Some(pi) = self.primary_idx {
                    if best != pi {
                        let cur = &self.paths[pi];
                        let cand = &self.paths[best];
                        let cur_spiked = cur.srtt_ms >= self.failover_rtt_ms || cur.loss_permille > self.max_loss_permille;
                        let cand_clean = cand.srtt_ms < self.failover_rtt_ms && cand.loss_permille <= self.max_loss_permille;
                        let clearly_better = (cand_clean && (cur_spiked || cand.tier < cur.tier))
                            || (cur_spiked && cand.loss_permille + 50 < cur.loss_permille)
                            || (cur.srtt_ms >= self.failover_rtt_ms
                                && u64::from(cand.srtt_ms) + 30 < u64::from(cur.srtt_ms))
                            || (u64::from(cand.srtt_ms) * 10 <= u64::from(cur.srtt_ms) * 8);
                        if clearly_better {
                            if self.promote_cand_idx != Some(best) || self.promote_watch_cur != cur_spiked {
                                self.promote_cand_idx = Some(best);
                                self.promote_wins = 1;
                                self.promote_watch_cur = cur_spiked;
                                self.last_promote_gen = if cur_spiked { cur.update_gen } else { cand.update_gen };
                            } else {
                                let watched_gen = if self.promote_watch_cur { cur.update_gen } else { cand.update_gen };
                                if watched_gen != self.last_promote_gen {
                                    self.promote_wins = self.promote_wins.saturating_add(1);
                                    self.last_promote_gen = watched_gen;
                                }
                            }
                            if self.promote_wins >= 2 {
                                self.primary_idx = Some(best);
                                self.promote_cand_idx = None;
                                self.promote_wins = 0;
                                self.promote_watch_cur = false;
                            }
                        } else {
                            self.promote_cand_idx = None;
                            self.promote_wins = 0;
                            self.promote_watch_cur = false;
                        }
                    } else {
                        self.promote_cand_idx = None;
                        self.promote_wins = 0;
                        self.promote_watch_cur = false;
                    }
                }
                vec![self.paths[self.primary_idx.unwrap()].path_id]
            }
            MpMode::EcfStream => {
                let mut fastest = usable[0];
                for &idx in &usable[1..] {
                    if self.paths[idx].srtt_ms < self.paths[fastest].srtt_ms {
                        fastest = idx;
                    }
                }
                let mut chosen = fastest;
                let mut chosen_fin = Self::ecf_finish_ms(&self.paths[fastest], est_bytes);
                for &idx in &usable {
                    if idx == fastest {
                        continue;
                    }
                    let fin = Self::ecf_finish_ms(&self.paths[idx], est_bytes);
                    if fin < chosen_fin {
                        chosen = idx;
                        chosen_fin = fin;
                    }
                }
                vec![self.paths[chosen].path_id]
            }
        }
    }

    pub fn on_stream_open(&mut self, path_id: u32, est_bytes: u64) -> bool {
        let Some(idx) = self.find_idx(path_id) else { return false };
        let p = &mut self.paths[idx];
        p.active_streams = p.active_streams.saturating_add(1);
        p.inflight_bytes = p.inflight_bytes.saturating_add(est_bytes);
        true
    }

    pub fn on_stream_close(&mut self, path_id: u32, est_bytes: u64) -> bool {
        let Some(idx) = self.find_idx(path_id) else { return false };
        let p = &mut self.paths[idx];
        p.active_streams = p.active_streams.saturating_sub(1);
        p.inflight_bytes = p.inflight_bytes.saturating_sub(est_bytes);
        true
    }
}

#[derive(Debug, Default)]
pub struct MpDedup {
    initialized: bool,
    highest_seq: u32,
    window_bits: [u64; 4],
    pub delivered: u64,
    pub duplicates: u64,
    pub stale_dropped: u64,
}

fn seq32_more_recent(a: u32, b: u32) -> bool {
    (a > b && a.wrapping_sub(b) < 0x8000_0000) || (a < b && b.wrapping_sub(a) > 0x8000_0000)
}

impl MpDedup {
    fn shift_left(&mut self, shift: u32) {
        if shift == 0 {
            return;
        }
        if shift >= MP_DEDUP_WINDOW {
            self.window_bits = [0; 4];
            return;
        }
        let words = (shift / 64) as usize;
        let bits = shift % 64;
        let mut tmp = [0u64; 4];
        for i in 0..4 {
            if i + words < 4 {
                tmp[i + words] |= self.window_bits[i] << bits;
            }
            if bits != 0 && i + words + 1 < 4 {
                tmp[i + words + 1] |= self.window_bits[i] >> (64 - bits);
            }
        }
        self.window_bits = tmp;
    }

    fn set_bit(&mut self, pos: u32) {
        self.window_bits[(pos / 64) as usize] |= 1u64 << (pos % 64);
    }

    fn test_bit(&self, pos: u32) -> bool {
        (self.window_bits[(pos / 64) as usize] & (1u64 << (pos % 64))) != 0
    }

    pub fn accept(&mut self, seq: u32) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.highest_seq = seq;
            self.window_bits = [0; 4];
            self.delivered += 1;
            return true;
        }
        if seq == self.highest_seq {
            self.duplicates += 1;
            return false;
        }
        if seq32_more_recent(seq, self.highest_seq) {
            let diff = seq.wrapping_sub(self.highest_seq);
            if diff <= MP_DEDUP_WINDOW {
                self.shift_left(diff);
                self.set_bit(diff - 1);
            } else {
                self.window_bits = [0; 4];
            }
            self.highest_seq = seq;
            self.delivered += 1;
            return true;
        }
        let diff = self.highest_seq.wrapping_sub(seq);
        if diff == 0 || diff > MP_DEDUP_WINDOW {
            self.stale_dropped += 1;
            return false;
        }
        if self.test_bit(diff - 1) {
            self.duplicates += 1;
            return false;
        }
        self.set_bit(diff - 1);
        self.delivered += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_modes_epoch_hysteresis_256pkt_dedup_and_ecf_match_c() {
        let mut mp = MpScheduler::new(MpMode::MainBackup);
        assert!(mp.update_path(2, 2, true, 52, 0, 5 * 1024 * 1024));
        assert_eq!(mp.select(65536), vec![2]);
        assert!(mp.update_path(1, 1, true, 20, 0, 10 * 1024 * 1024));
        // Burst select() on same telemetry epoch must NOT bypass 2-sample hysteresis!
        assert_eq!(mp.select(65536), vec![2]);
        assert_eq!(mp.select(65536), vec![2]);
        assert!(mp.update_path(1, 1, true, 19, 0, 10 * 1024 * 1024));
        assert_eq!(mp.select(65536), vec![1]);

        // Cross-tier RTT spike (>400ms): unrelated 3rd path OR routine peer heartbeat MUST NOT advance hysteresis!
        assert!(mp.update_path(1, 1, true, 900, 0, 10 * 1024 * 1024));
        assert_eq!(mp.select(65536), vec![1]);
        assert!(mp.update_path(3, 3, true, 120, 0, 10 * 1024 * 1024));
        assert_eq!(mp.select(65536), vec![1]);
        assert!(mp.update_path(2, 2, true, 52, 0, 5 * 1024 * 1024));
        assert_eq!(mp.select(65536), vec![1]);
        mp.remove_path(3);
        assert!(mp.update_path(1, 1, true, 920, 0, 10 * 1024 * 1024));
        assert_eq!(mp.select(65536), vec![2]);

        // REDUNDANT + 256-packet sliding dedup + separate stale_dropped counter
        assert!(mp.update_path(1, 1, true, 20, 0, 10 * 1024 * 1024));
        mp.mode = MpMode::Redundant;
        assert_eq!(mp.select(128), vec![1, 2]);
        let mut dd = MpDedup::default();
        assert!(dd.accept(0xffff_fffe));
        assert!(!dd.accept(0xffff_fffe));
        assert!(dd.accept(1));
        assert!(dd.accept(0xffff_ffff));
        assert!(!dd.accept(0xffff_ffff));
        assert!(dd.accept(201));
        assert!(!dd.accept(1)); // Inside 256-pkt window -> duplicate
        assert!(dd.accept(150));
        assert!(dd.accept(501));
        assert!(!dd.accept(10)); // Outside 256-pkt window -> stale_dropped
        assert_eq!((dd.delivered, dd.duplicates, dd.stale_dropped), (6, 3, 1));

        // ECF_STREAM asymmetric 20ms vs 52ms BLEST guard
        mp.mode = MpMode::EcfStream;
        assert_eq!(mp.select(65536), vec![1]);
        assert!(mp.on_stream_open(1, 1024 * 1024));
        assert_eq!(mp.select(65536), vec![2]);
        assert!(mp.on_stream_close(1, 1024 * 1024));
        assert_eq!(mp.select(65536), vec![1]);
    }
}
