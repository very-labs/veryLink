//! Bidirectional DRR QoS scheduler (arbitrary slot count, weights 1..=8) and RTT-gated BDP auto-tuner.

use crate::caps::{INITIAL_STREAM_WIN, MAX_STREAM_WIN};

pub const MIN_WEIGHT: u8 = 1;
pub const MAX_WEIGHT: u8 = 8;
pub const QUANTUM_BYTES: u32 = 1200;

#[derive(Debug, Clone)]
pub struct StreamSchedSlot {
    pub id: u32,
    pub weight: u8,
    pub deficit: u32,
    pub queued_bytes: usize,
    pub aborted: bool,
}

#[derive(Debug, Default)]
pub struct DrrScheduler {
    slots: Vec<StreamSchedSlot>,
    cursor: usize,
}

impl DrrScheduler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn open_stream(&mut self, id: u32, weight: u8) {
        let w = weight.clamp(MIN_WEIGHT, MAX_WEIGHT);
        if let Some(s) = self.slots.iter_mut().find(|s| s.id == id) {
            s.weight = w;
            s.aborted = false;
            return;
        }
        self.slots.push(StreamSchedSlot { id, weight: w, deficit: 0, queued_bytes: 0, aborted: false });
    }

    pub fn set_priority(&mut self, id: u32, weight: u8) {
        let w = weight.clamp(MIN_WEIGHT, MAX_WEIGHT);
        if let Some(s) = self.slots.iter_mut().find(|s| s.id == id) {
            s.weight = w;
        }
    }

    pub fn set_queued(&mut self, id: u32, bytes: usize) {
        if let Some(s) = self.slots.iter_mut().find(|s| s.id == id) {
            s.queued_bytes = bytes;
        }
    }

    pub fn abort_stream(&mut self, id: u32) {
        self.slots.retain(|s| s.id != id);
        if self.cursor >= self.slots.len() {
            self.cursor = 0;
        }
    }

    /// Pick next stream ID and byte budget according to weighted Deficit Round-Robin.
    pub fn next_pick(&mut self, max_chunk: usize) -> Option<(u32, usize)> {
        let n = self.slots.len();
        if n == 0 || max_chunk == 0 {
            return None;
        }
        for _ in 0..(n * 2) {
            let idx = self.cursor % self.slots.len();
            let slot = &mut self.slots[idx];
            if slot.aborted || slot.queued_bytes == 0 {
                slot.deficit = 0;
                self.cursor = (idx + 1) % self.slots.len();
                continue;
            }
            if slot.deficit == 0 {
                slot.deficit = u32::from(slot.weight) * QUANTUM_BYTES;
            }
            let send = (slot.deficit as usize).min(slot.queued_bytes).min(max_chunk);
            slot.deficit = slot.deficit.saturating_sub(send as u32);
            slot.queued_bytes -= send;
            let id = slot.id;
            if slot.deficit == 0 || slot.queued_bytes == 0 {
                self.cursor = (idx + 1) % self.slots.len();
            }
            return Some((id, send));
        }
        None
    }
}

/// RTT-gated power-of-2 BDP receive window auto-tuner (`64 KiB -> 2 MiB`, bounded by `mem_cap`).
#[derive(Debug, Clone)]
pub struct BdpWindowTuner {
    pub current_win: u32,
    pub max_win: u32,
    pub last_grow_ms: u64,
    pub consumed_in_epoch: u64,
}

impl BdpWindowTuner {
    pub fn new(max_win: u32) -> Self {
        let capped = max_win.clamp(INITIAL_STREAM_WIN, MAX_STREAM_WIN);
        Self { current_win: INITIAL_STREAM_WIN, max_win: capped, last_grow_ms: 0, consumed_in_epoch: 0 }
    }

    /// Record consumed bytes and double window if app drains >= current_win within 2*srtt
    /// and total connection mux RAM stays within `conn_mem_cap`.
    pub fn on_consume(
        &mut self,
        bytes: usize,
        now_ms: u64,
        srtt_ms: u64,
        conn_mem_used: usize,
        conn_mem_cap: usize,
    ) -> u32 {
        self.consumed_in_epoch = self.consumed_in_epoch.saturating_add(bytes as u64);
        let rtt_gate = (srtt_ms.max(20)).saturating_mul(2);
        if self.last_grow_ms == 0 {
            self.last_grow_ms = now_ms;
            return self.current_win;
        }
        if now_ms >= self.last_grow_ms && (now_ms - self.last_grow_ms) >= rtt_gate {
            if self.consumed_in_epoch >= u64::from(self.current_win) && self.current_win < self.max_win {
                let next = self.current_win.saturating_mul(2).min(self.max_win);
                let delta = (next - self.current_win) as usize;
                if conn_mem_used.saturating_add(delta) <= conn_mem_cap {
                    self.current_win = next;
                }
            }
            self.consumed_in_epoch = 0;
            self.last_grow_ms = now_ms;
        }
        self.current_win
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drr_respects_4_to_1_weight_ratio() {
        let mut sched = DrrScheduler::new();
        sched.open_stream(1, 4); // high-priority media
        sched.open_stream(2, 1); // low-priority bulk
        sched.set_queued(1, 48_000);
        sched.set_queued(2, 48_000);

        let (mut b1, mut b2) = (0usize, 0usize);
        for _ in 0..40 {
            let (id, n) = sched.next_pick(1200).unwrap();
            if id == 1 { b1 += n; } else { b2 += n; }
        }
        assert_eq!(b1 / b2, 4);
    }

    #[test]
    fn bdp_grows_only_under_memory_cap() {
        let mut t = BdpWindowTuner::new(MAX_STREAM_WIN);
        assert_eq!(t.on_consume(65536, 100, 50, 128 * 1024, 512 * 1024), 65536);
        // After 2*50 = 100ms, draining 64 KiB doubles window to 128 KiB
        assert_eq!(t.on_consume(65536, 220, 50, 128 * 1024, 512 * 1024), 131072);
        // Exceeding conn_mem_cap refuses growth cleanly
        assert_eq!(t.on_consume(131072, 350, 50, 480 * 1024, 512 * 1024), 131072);
    }
}
