//! Pure-safe (`#![forbid(unsafe_code)]`) Realtime Sync & Mobile-Companion Extension (`docs/35`),
//! wire-identical to `modules/sync/include/vlink_sync.h` & `src/sync/sync.c`.

pub const SYNC_CAP_BIT: u32 = 1 << 17;
pub const SYNC_MSG_DATAGRAM: u8 = 0xa0;
pub const SYNC_MSG_CLOCK_PING: u8 = 0xa1;
pub const SYNC_MSG_CLOCK_PONG: u8 = 0xa2;
pub const SYNC_MSG_RESUME_REQ: u8 = 0xa3;

pub const SYNC_ACK_HDR_LEN: usize = 13;
pub const SYNC_HDR_HAS_ACK: u8 = 0x01;
pub const SYNC_ACK_WINDOW: usize = 256;
pub const SYNC_REPLAY_CAP: usize = 128;
pub const SYNC_REPLAY_MAX_BODY: usize = 1024;
pub const SYNC_LATEST_CAP: usize = 64;
pub const SYNC_LATEST_MAX_BODY: usize = 512;

/// Strict RFC 1982 half-space comparison (exact distance 32768 is incomparable and returns false).
pub fn seq_more_recent(a: u16, b: u16) -> bool {
    (a > b && a.wrapping_sub(b) < 32768) || (a < b && b.wrapping_sub(a) > 32768)
}

#[derive(Debug, Clone, Copy, Default)]
struct SentSlot {
    active: bool,
    seq: u16,
    sent_ms: u64,
    user_tag: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckEvent {
    pub seq: u16,
    pub user_tag: u64,
    pub rtt_ms: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LossEvent {
    pub seq: u16,
    pub user_tag: u64,
}

#[derive(Debug, Clone)]
pub struct ReadResult {
    pub remote_seq: u16,
    pub duplicate: bool,
    pub acked: Vec<AckEvent>,
    pub lost: Vec<LossEvent>,
}

/// 13-byte 64-bit ACK/Loss bitmask tracker (`[flags][seq][ack][ack_bits]`).
#[derive(Debug)]
pub struct SyncAck {
    pub next_send_seq: u16,
    has_sent: bool,
    remote_seq: Option<u16>,
    remote_bits: u64,
    highest_peer_ack: Option<u16>,
    sent: [SentSlot; SYNC_ACK_WINDOW],
    pub total_acked: u64,
    pub total_lost: u64,
}

impl Default for SyncAck {
    fn default() -> Self {
        Self::new()
    }
}

impl SyncAck {
    pub fn new() -> Self {
        Self {
            next_send_seq: 0,
            has_sent: false,
            remote_seq: None,
            remote_bits: 0,
            highest_peer_ack: None,
            sent: [SentSlot::default(); SYNC_ACK_WINDOW],
            total_acked: 0,
            total_lost: 0,
        }
    }

    pub fn write_hdr(&mut self, now_ms: u64, user_tag: u64) -> ([u8; SYNC_ACK_HDR_LEN], u16, Option<LossEvent>) {
        let seq = self.next_send_seq;
        self.next_send_seq = self.next_send_seq.wrapping_add(1);
        let slot = &mut self.sent[(seq as usize) % SYNC_ACK_WINDOW];
        let overwritten_loss = if slot.active {
            self.total_lost += 1;
            Some(LossEvent { seq: slot.seq, user_tag: slot.user_tag })
        } else {
            None
        };
        *slot = SentSlot { active: true, seq, sent_ms: now_ms, user_tag };
        self.has_sent = true;

        let mut hdr = [0u8; SYNC_ACK_HDR_LEN];
        if let Some(rseq) = self.remote_seq {
            hdr[0] = SYNC_HDR_HAS_ACK;
            hdr[3..5].copy_from_slice(&rseq.to_be_bytes());
            hdr[5..13].copy_from_slice(&self.remote_bits.to_be_bytes());
        }
        hdr[1..3].copy_from_slice(&seq.to_be_bytes());
        (hdr, seq, overwritten_loss)
    }

    fn take_ack(&mut self, acked_seq: u16, now_ms: u64) -> Option<AckEvent> {
        let slot = &mut self.sent[(acked_seq as usize) % SYNC_ACK_WINDOW];
        if !slot.active || slot.seq != acked_seq {
            return None;
        }
        let rtt = now_ms.saturating_sub(slot.sent_ms).min(u32::MAX as u64) as u32;
        let ev = AckEvent { seq: acked_seq, user_tag: slot.user_tag, rtt_ms: rtt };
        slot.active = false;
        self.total_acked += 1;
        Some(ev)
    }

    pub fn read_hdr(&mut self, hdr: &[u8; SYNC_ACK_HDR_LEN], now_ms: u64) -> ReadResult {
        let flags = hdr[0];
        let rseq = u16::from_be_bytes([hdr[1], hdr[2]]);
        let peer_ack = u16::from_be_bytes([hdr[3], hdr[4]]);
        let peer_bits = u64::from_be_bytes(hdr[5..13].try_into().unwrap());

        let mut duplicate = false;
        let mut stale = false;
        match self.remote_seq {
            None => {
                self.remote_seq = Some(rseq);
                self.remote_bits = 0;
            }
            Some(cur) if rseq == cur => duplicate = true,
            Some(cur) if seq_more_recent(rseq, cur) => {
                let diff = rseq.wrapping_sub(cur);
                if diff <= 64 {
                    self.remote_bits = if diff == 64 {
                        1u64 << 63
                    } else {
                        (self.remote_bits << diff) | (1u64 << (diff - 1))
                    };
                } else {
                    self.remote_bits = 0;
                }
                self.remote_seq = Some(rseq);
            }
            Some(cur) => {
                let diff = cur.wrapping_sub(rseq);
                if diff == 0 || diff > 64 {
                    duplicate = true;
                    stale = true;
                } else {
                    let mask = 1u64 << (diff - 1);
                    if (self.remote_bits & mask) != 0 {
                        duplicate = true;
                    } else {
                        self.remote_bits |= mask;
                    }
                }
            }
        }

        let mut acked = Vec::new();
        let mut lost = Vec::new();
        let last_sent = self.next_send_seq.wrapping_sub(1);
        let valid_peer_ack = self.has_sent && !seq_more_recent(peer_ack, last_sent);
        if !stale && valid_peer_ack && (flags & SYNC_HDR_HAS_ACK) != 0 {
            for i in (0u32..64).rev() {
                if (peer_bits & (1u64 << i)) != 0 {
                    let s = peer_ack.wrapping_sub(1).wrapping_sub(i as u16);
                    if let Some(ev) = self.take_ack(s, now_ms) {
                        acked.push(ev);
                    }
                }
            }
            if let Some(ev) = self.take_ack(peer_ack, now_ms) {
                acked.push(ev);
            }
            let advanced = self.highest_peer_ack.is_none_or(|hi| seq_more_recent(peer_ack, hi));
            if advanced {
                self.highest_peer_ack = Some(peer_ack);
                for slot in &mut self.sent {
                    if slot.active && seq_more_recent(peer_ack, slot.seq) && peer_ack.wrapping_sub(slot.seq) > 64 {
                        lost.push(LossEvent { seq: slot.seq, user_tag: slot.user_tag });
                        slot.active = false;
                        self.total_lost += 1;
                    }
                }
            }
        }
        ReadResult { remote_seq: rseq, duplicate, acked, lost }
    }

    pub fn sweep_timeouts(&mut self, now_ms: u64, loss_timeout_ms: u64) -> Vec<LossEvent> {
        if loss_timeout_ms == 0 {
            return Vec::new();
        }
        let mut lost = Vec::new();
        for slot in &mut self.sent {
            if slot.active && now_ms.saturating_sub(slot.sent_ms) >= loss_timeout_ms {
                lost.push(LossEvent { seq: slot.seq, user_tag: slot.user_tag });
                slot.active = false;
                self.total_lost += 1;
            }
        }
        lost
    }
}

/// RFC 3550 jitter & integer-domain clock offset estimator.
#[derive(Debug, Clone, Default)]
pub struct SyncClock {
    pub initialized: bool,
    pub srtt_ms: f64,
    pub jitter_ms: f64,
    pub offset_ms: f64,
    pub last_rtt_ms: u32,
    pub samples: u32,
}

impl SyncClock {
    pub fn sample(&mut self, client_send_ms: u64, server_recv_ms: u64, client_recv_ms: u64) -> bool {
        if client_recv_ms < client_send_ms {
            return false;
        }
        let rtt64 = client_recv_ms - client_send_ms;
        if rtt64 > 60_000 {
            return false;
        }
        let rtt = rtt64 as f64;
        let est_offset = if server_recv_ms >= client_send_ms {
            (server_recv_ms - client_send_ms) as f64 - rtt * 0.5
        } else {
            -((client_send_ms - server_recv_ms) as f64) - rtt * 0.5
        };
        if !self.initialized {
            self.initialized = true;
            self.srtt_ms = rtt;
            self.jitter_ms = 0.0;
            self.offset_ms = est_offset;
        } else {
            let diff = (rtt - f64::from(self.last_rtt_ms)).abs();
            self.jitter_ms += (diff - self.jitter_ms) * 0.0625;
            self.srtt_ms += (rtt - self.srtt_ms) * 0.125;
            self.offset_ms += (est_offset - self.offset_ms) * 0.125;
        }
        self.last_rtt_ms = rtt64 as u32;
        self.samples = self.samples.saturating_add(1);
        true
    }

    pub fn target_delay_ms(&self, min_ms: u32, max_ms: u32) -> u32 {
        let (lo, hi) = if min_ms <= max_ms { (min_ms, max_ms) } else { (max_ms, min_ms) };
        if !self.initialized {
            return lo;
        }
        let target = self.srtt_ms * 0.5 + self.jitter_ms * 2.0;
        (target.round() as u32).clamp(lo, hi)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayEvent {
    pub event_id: u64,
    pub channel: u8,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayError {
    InvalidInput,
    GapTooOld,
}

/// Bounded mobile reconnect-resume event replay ring (`SYNC_REPLAY_CAP = 128`).
#[derive(Debug)]
pub struct SyncReplayLog {
    ring: Vec<Option<ReplayEvent>>,
    next_event_id: u64,
    count: usize,
}

impl Default for SyncReplayLog {
    fn default() -> Self {
        Self::new()
    }
}

impl SyncReplayLog {
    pub fn new() -> Self {
        Self { ring: vec![None; SYNC_REPLAY_CAP], next_event_id: 1, count: 0 }
    }

    pub fn push(&mut self, channel: u8, body: &[u8]) -> Result<u64, ReplayError> {
        if body.len() > SYNC_REPLAY_MAX_BODY || self.next_event_id == u64::MAX {
            return Err(ReplayError::InvalidInput);
        }
        let id = self.next_event_id;
        self.next_event_id += 1;
        let idx = ((id - 1) as usize) % SYNC_REPLAY_CAP;
        self.ring[idx] = Some(ReplayEvent { event_id: id, channel, body: body.to_vec() });
        if self.count < SYNC_REPLAY_CAP {
            self.count += 1;
        }
        Ok(id)
    }

    pub fn replay_since(&self, last_seen_id: u64) -> Result<Vec<&ReplayEvent>, ReplayError> {
        let newest = self.next_event_id - 1;
        if last_seen_id > newest {
            return Err(ReplayError::GapTooOld);
        }
        if self.count == 0 || last_seen_id == newest {
            return Ok(Vec::new());
        }
        let oldest = newest - (self.count as u64) + 1;
        if last_seen_id + 1 < oldest {
            return Err(ReplayError::GapTooOld);
        }
        let mut out = Vec::with_capacity((newest - last_seen_id) as usize);
        for id in (last_seen_id + 1)..=newest {
            let idx = ((id - 1) as usize) % SYNC_REPLAY_CAP;
            match self.ring[idx].as_ref() {
                Some(ev) if ev.event_id == id => out.push(ev),
                _ => return Err(ReplayError::GapTooOld),
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Clone)]
struct LatestSlot {
    channel: u8,
    key: u64,
    body: Vec<u8>,
}

/// Round-robin keyed `UNRELIABLE_LATEST` coalesce queue.
#[derive(Debug)]
pub struct SyncLatestQueue {
    slots: Vec<Option<LatestSlot>>,
    pop_cursor: usize,
    pub overwritten: u64,
}

impl Default for SyncLatestQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl SyncLatestQueue {
    pub fn new() -> Self {
        Self { slots: vec![None; SYNC_LATEST_CAP], pop_cursor: 0, overwritten: 0 }
    }

    pub fn put(&mut self, channel: u8, key: u64, body: &[u8]) -> bool {
        if body.len() > SYNC_LATEST_MAX_BODY {
            return false;
        }
        let mut free_idx = None;
        for (i, slot) in self.slots.iter_mut().enumerate() {
            match slot {
                Some(s) if s.channel == channel && s.key == key => {
                    s.body.clear();
                    s.body.extend_from_slice(body);
                    self.overwritten += 1;
                    return true;
                }
                None if free_idx.is_none() => free_idx = Some(i),
                _ => {}
            }
        }
        if let Some(idx) = free_idx {
            self.slots[idx] = Some(LatestSlot { channel, key, body: body.to_vec() });
            true
        } else {
            false
        }
    }

    pub fn pop(&mut self) -> Option<(u8, u64, Vec<u8>)> {
        for step in 0..SYNC_LATEST_CAP {
            let idx = (self.pop_cursor + step) % SYNC_LATEST_CAP;
            if let Some(s) = self.slots[idx].take() {
                self.pop_cursor = (idx + 1) % SYNC_LATEST_CAP;
                return Some((s.channel, s.key, s.body));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ack_has_ack_flag_wraparound_replay_and_round_robin() {
        assert!(seq_more_recent(1, 65534));
        assert!(!seq_more_recent(32768, 0));

        // Simultaneous first packet MUST NOT false-ACK seq=0
        let mut p1 = SyncAck::new();
        let mut p2 = SyncAck::new();
        let (_h1, s1, _) = p1.write_hdr(10, 777);
        let (h2, _, _) = p2.write_hdr(10, 888);
        assert_eq!(s1, 0);
        assert_eq!(h2[0] & SYNC_HDR_HAS_ACK, 0);
        assert!(p1.read_hdr(&h2, 15).acked.is_empty());

        // Mobile replay ring + GAP_TOO_OLD
        let mut log = SyncReplayLog::new();
        for i in 0..5u8 {
            log.push(0, &[i]).unwrap();
        }
        let missed = log.replay_since(2).unwrap();
        assert_eq!(missed.iter().map(|e| e.event_id).collect::<Vec<_>>(), vec![3, 4, 5]);
        for i in 0..140u8 {
            log.push(0, &[i]).unwrap();
        }
        assert_eq!(log.replay_since(2), Err(ReplayError::GapTooOld));

        // Round-robin fairness on UNRELIABLE_LATEST
        let mut q = SyncLatestQueue::new();
        assert!(q.put(1, 10, b"a"));
        assert!(q.put(1, 20, b"b"));
        assert_eq!(q.pop().unwrap().1, 10);
        assert!(q.put(1, 10, b"a2"));
        assert_eq!(q.pop().unwrap().1, 20); // Slot 1 served before re-inserted slot 0!
    }
}
