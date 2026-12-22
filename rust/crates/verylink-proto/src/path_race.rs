//! Fast First-Connect & continuous background dynamic path promotion (`vlink_path_race`).

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PathTier {
    Lan = 0,
    Direct = 1,
    PrimaryRelay = 2,
    BulkRelay = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromoteAction {
    None,
    SwitchPrimary(u32),
    ActivateBulk(u32),
    DeactivateBulk(u32),
}

#[derive(Debug, Clone)]
struct Cand {
    id: u32,
    tier: PathTier,
    probed: bool,
    reachable: bool,
    ema_rtt_ms: u64,
    loss_permille: u16,
    score: u32,
    consecutive_wins: u8,
    last_ok_ms: u64,
}

impl Cand {
    fn compute_score(&self) -> u32 {
        if !self.probed || !self.reachable {
            return 0;
        }
        let base: u32 = match self.tier {
            PathTier::Lan => 1000,
            PathTier::Direct => 820,
            PathTier::PrimaryRelay => 650,
            PathTier::BulkRelay => 580,
        };
        let rtt_pen = self.ema_rtt_ms.min(500) as u32;
        let loss_pen = u32::from(self.loss_permille) * 2;
        base.saturating_sub(rtt_pen + loss_pen).max(1)
    }

    fn beats(&self, cur: &Cand) -> bool {
        if !cur.reachable {
            return true;
        }
        let tier_up = self.tier < cur.tier && self.loss_permille <= 20;
        let rtt_better = cur.ema_rtt_ms > 0
            && self.ema_rtt_ms.saturating_add(15) <= cur.ema_rtt_ms
            && self.ema_rtt_ms.saturating_mul(4) <= cur.ema_rtt_ms.saturating_mul(3);
        self.score >= cur.score.saturating_add(20) && (tier_up || rtt_better)
    }
}

#[derive(Debug)]
pub struct PathRace {
    cands: Vec<Cand>,
    active_primary: Option<u32>,
    active_bulk: Option<u32>,
    last_good: Option<u32>,
    last_switch_ms: u64,
    bulk_idle_since: Option<u64>,
    pub cooldown_ms: u64,
    pub bulk_idle_ms: u64,
    pub probe_stale_ms: u64,
}

impl Default for PathRace {
    fn default() -> Self {
        Self::new()
    }
}

impl PathRace {
    pub fn new() -> Self {
        Self {
            cands: Vec::new(),
            active_primary: None,
            active_bulk: None,
            last_good: None,
            last_switch_ms: 0,
            bulk_idle_since: None,
            cooldown_ms: 15_000,
            bulk_idle_ms: 60_000,
            probe_stale_ms: 30_000,
        }
    }

    pub fn add(&mut self, id: u32, tier: PathTier) -> bool {
        if id == 0 || self.cands.iter().any(|c| c.id == id) {
            return false;
        }
        self.cands.push(Cand {
            id, tier, probed: false, reachable: false, ema_rtt_ms: 0,
            loss_permille: 0, score: 0, consecutive_wins: 0, last_ok_ms: 0,
        });
        true
    }

    pub fn first_wave(&self, on_wifi: bool, max_out: usize) -> Vec<u32> {
        let mut out = Vec::new();
        let mut push = |id: u32| {
            if out.len() < max_out && !out.contains(&id) {
                out.push(id);
            }
        };
        if on_wifi {
            for c in &self.cands {
                if c.tier == PathTier::Lan { push(c.id); }
            }
        }
        if let Some(lg) = self.last_good {
            if let Some(c) = self.cands.iter().find(|c| c.id == lg) {
                if on_wifi || c.tier != PathTier::Lan { push(lg); }
            }
        }
        for tier in [PathTier::PrimaryRelay, PathTier::Direct, PathTier::BulkRelay] {
            for c in &self.cands {
                if c.tier == tier { push(c.id); }
            }
        }
        out
    }

    pub fn set_active(&mut self, id: u32, now_ms: u64) {
        if !self.cands.iter().any(|c| c.id == id) {
            return;
        }
        self.active_primary = Some(id);
        self.last_good = Some(id);
        self.last_switch_ms = now_ms;
        if self.active_bulk == Some(id) {
            self.active_bulk = None;
            self.bulk_idle_since = None;
        }
        for c in &mut self.cands {
            c.consecutive_wins = 0;
        }
    }

    pub fn record_probe(&mut self, id: u32, ok: bool, rtt_ms: u32, loss_permille: u16, now_ms: u64) -> bool {
        let Some(idx) = self.cands.iter().position(|c| c.id == id) else { return false };
        {
            let c = &mut self.cands[idx];
            c.probed = true;
            c.reachable = ok;
            if !ok {
                c.loss_permille = 1000;
                c.score = 0;
                c.consecutive_wins = 0;
                return true;
            }
            c.last_ok_ms = now_ms;
            c.loss_permille = loss_permille.min(1000);
            let clamped = u64::from(rtt_ms.min(60_000));
            c.ema_rtt_ms = if c.ema_rtt_ms == 0 { clamped } else { (c.ema_rtt_ms * 3 + clamped) / 4 };
            c.score = c.compute_score();
        }
        if self.active_primary == Some(id) {
            let cur = self.cands[idx].clone();
            for other in &mut self.cands {
                if other.id != id && !other.beats(&cur) {
                    other.consecutive_wins = 0;
                }
            }
        } else if let Some(cur) = self.active_primary.and_then(|pid| self.cands.iter().find(|c| c.id == pid)).cloned() {
            let c = &mut self.cands[idx];
            if c.beats(&cur) {
                c.consecutive_wins = c.consecutive_wins.saturating_add(1);
            } else {
                c.consecutive_wins = 0;
            }
        }
        true
    }

    fn is_fresh(&self, c: &Cand, now_ms: u64) -> bool {
        c.probed && c.reachable && now_ms >= c.last_ok_ms && (now_ms - c.last_ok_ms) <= self.probe_stale_ms
    }

    pub fn evaluate(&mut self, now_ms: u64, bulk_active_streams: usize) -> PromoteAction {
        let cur = self.active_primary.and_then(|pid| self.cands.iter().find(|c| c.id == pid)).cloned();
        let cur_down = cur.as_ref().is_none_or(|c| !self.is_fresh(c, now_ms));
        let cooldown_ok = now_ms >= self.last_switch_ms && (now_ms - self.last_switch_ms) >= self.cooldown_ms;

        if cur_down || cooldown_ok {
            let winner_id = self.cands.iter()
                .filter(|c| self.is_fresh(c, now_ms) && Some(c.id) != self.active_primary)
                .filter(|c| cur_down || (c.consecutive_wins >= 2 && cur.as_ref().is_some_and(|p| c.beats(p))))
                .max_by_key(|c| c.score)
                .map(|c| c.id);
            if let Some(wid) = winner_id {
                self.set_active(wid, now_ms);
                return PromoteAction::SwitchPrimary(wid);
            }
        }

        if let Some(bid) = self.active_bulk {
            let healthy = self.cands.iter().find(|c| c.id == bid)
                .is_some_and(|c| self.is_fresh(c, now_ms) && c.loss_permille <= 30 && Some(c.id) != self.active_primary);
            if !healthy {
                self.active_bulk = None;
                self.bulk_idle_since = None;
                return PromoteAction::DeactivateBulk(bid);
            }
        }

        if bulk_active_streams >= 2 {
            self.bulk_idle_since = None;
            if self.active_bulk.is_none() {
                let best_bulk = self.cands.iter()
                    .filter(|c| self.is_fresh(c, now_ms) && Some(c.id) != self.active_primary && c.loss_permille <= 30)
                    .filter(|c| matches!(c.tier, PathTier::Direct | PathTier::BulkRelay))
                    .max_by_key(|c| c.score)
                    .map(|c| c.id);
                if let Some(bid) = best_bulk {
                    self.active_bulk = Some(bid);
                    return PromoteAction::ActivateBulk(bid);
                }
            }
        } else if let Some(bid) = self.active_bulk {
            match self.bulk_idle_since {
                None => self.bulk_idle_since = Some(now_ms),
                Some(since) if now_ms >= since && (now_ms - since) >= self.bulk_idle_ms => {
                    self.active_bulk = None;
                    self.bulk_idle_since = None;
                    return PromoteAction::DeactivateBulk(bid);
                }
                _ => {}
            }
        }
        PromoteAction::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_connect_hysteresis_and_primary_ne_bulk() {
        let mut r = PathRace::new();
        assert!(r.add(1, PathTier::Lan));
        assert!(r.add(2, PathTier::Direct));
        assert!(r.add(3, PathTier::PrimaryRelay));
        assert!(r.add(4, PathTier::BulkRelay));

        assert_eq!(r.first_wave(false, 4), vec![3, 2, 4]);
        r.set_active(3, 1_000);
        r.record_probe(3, true, 136, 0, 2_000);
        r.record_probe(2, true, 30, 0, 17_000);
        assert_eq!(r.evaluate(17_000, 0), PromoteAction::None);
        r.record_probe(2, true, 28, 0, 18_000);
        assert_eq!(r.evaluate(18_000, 0), PromoteAction::SwitchPrimary(2));

        r.record_probe(4, true, 55, 0, 19_000);
        assert_eq!(r.evaluate(20_000, 4), PromoteAction::ActivateBulk(4));
        r.set_active(4, 21_000);
        assert_eq!(r.active_bulk, None);
    }
}
