//! Real-time voice & remote input semantics (`vlink_rt_input`):
//! 1. 16 kHz PCM16 audio aging queue (1.0s -> 0.5s, preserving monotonic `seq`).
//! 2. Pointer accumulator + `+8 ms` / `+24 ms` stop-realign tail scheduler.
//! 3. Disconnect `ReleaseAll` 256-bit key/modifier/button guard.

use std::collections::VecDeque;

pub const AUDIO_MAX_SAMPLES: usize = 320;
pub const AUDIO_QUEUE_CAP: usize = 64;

#[derive(Debug, Clone)]
pub struct AudioFrame {
    pub capture_us: u64,
    pub seq: u32,
    pub pcm: Vec<i16>,
}

#[derive(Debug)]
pub struct AudioAgingQueue {
    ring: VecDeque<AudioFrame>,
    next_seq: u32,
    pub dropped_frames: u64,
    pub max_age_us: u64,
    pub target_age_us: u64,
}

impl AudioAgingQueue {
    pub fn new(max_age_us: u64, target_age_us: u64) -> Self {
        let max_a = if max_age_us == 0 { 1_000_000 } else { max_age_us };
        let tgt_a = if target_age_us > 0 && target_age_us < max_a { target_age_us } else { max_a / 2 };
        Self { ring: VecDeque::with_capacity(AUDIO_QUEUE_CAP), next_seq: 0, dropped_frames: 0, max_age_us: max_a, target_age_us: tgt_a }
    }

    pub fn push(&mut self, capture_us: u64, pcm: &[i16]) -> bool {
        if pcm.is_empty() || pcm.len() > AUDIO_MAX_SAMPLES {
            return false;
        }
        if let Some(oldest) = self.ring.front() {
            if capture_us >= oldest.capture_us && (capture_us - oldest.capture_us) > self.max_age_us {
                while let Some(o) = self.ring.front() {
                    if o.capture_us >= capture_us || (capture_us - o.capture_us) <= self.target_age_us {
                        break;
                    }
                    self.ring.pop_front();
                    self.dropped_frames += 1;
                }
            }
        }
        if self.ring.len() == AUDIO_QUEUE_CAP {
            self.ring.pop_front();
            self.dropped_frames += 1;
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.ring.push_back(AudioFrame { capture_us, seq, pcm: pcm.to_vec() });
        true
    }

    pub fn pop(&mut self) -> Option<AudioFrame> {
        self.ring.pop_front()
    }

    pub fn len(&self) -> usize {
        self.ring.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ring.is_empty()
    }
}

#[derive(Debug, Default, Clone)]
pub struct PointerCoalescer {
    pub x_total: i64,
    pub y_total: i64,
    last_move_ms: u64,
    tail_stage: u8,
}

impl PointerCoalescer {
    pub fn add(&mut self, dx: i32, dy: i32, now_ms: u64) {
        self.x_total = self.x_total.saturating_add(i64::from(dx));
        self.y_total = self.y_total.saturating_add(i64::from(dy));
        self.last_move_ms = now_ms;
        self.tail_stage = 1;
    }

    pub fn poll_tail(&mut self, now_ms: u64) -> Option<(i64, i64)> {
        if self.tail_stage == 0 || now_ms < self.last_move_ms {
            return None;
        }
        let elapsed = now_ms - self.last_move_ms;
        if self.tail_stage == 1 && elapsed >= 8 {
            self.tail_stage = if elapsed >= 24 { 0 } else { 2 };
            return Some((self.x_total, self.y_total));
        }
        if self.tail_stage == 2 && elapsed >= 24 {
            self.tail_stage = 0;
            return Some((self.x_total, self.y_total));
        }
        None
    }
}

#[derive(Debug, Default, Clone)]
pub struct InputSafetyGuard {
    keys: [u64; 4],
    modifiers: u8,
    buttons: u8,
}

impl InputSafetyGuard {
    pub fn set_key(&mut self, code: u8, down: bool) {
        let w = usize::from(code >> 6);
        let bit = 1u64 << (code & 63);
        if down { self.keys[w] |= bit; } else { self.keys[w] &= !bit; }
    }

    pub fn set_mod(&mut self, mask: u8, down: bool) {
        if down { self.modifiers |= mask; } else { self.modifiers &= !mask; }
    }

    pub fn set_button(&mut self, mask: u8, down: bool) {
        if down { self.buttons |= mask; } else { self.buttons &= !mask; }
    }

    pub fn any_held(&self) -> bool {
        (self.keys[0] | self.keys[1] | self.keys[2] | self.keys[3]) != 0
            || self.modifiers != 0
            || self.buttons != 0
    }

    pub fn release_all(
        &mut self,
        mut on_key: impl FnMut(u8),
        mut on_mod: impl FnMut(u8),
        mut on_btn: impl FnMut(u8),
    ) -> usize {
        let mut count = 0;
        for w in 0..4 {
            let mut bits = std::mem::take(&mut self.keys[w]);
            while bits != 0 {
                let b = bits.trailing_zeros() as u8;
                bits &= bits - 1;
                on_key(((w as u8) << 6) | b);
                count += 1;
            }
        }
        if self.modifiers != 0 {
            let m = std::mem::take(&mut self.modifiers);
            on_mod(m);
            count += 1;
        }
        if self.buttons != 0 {
            let b = std::mem::take(&mut self.buttons);
            on_btn(b);
            count += 1;
        }
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audio_aging_pointer_tail_and_release_all() {
        let mut q = AudioAgingQueue::new(1_000_000, 500_000);
        let pcm = [0i16; 320];
        for i in 0..60u64 {
            assert!(q.push(i * 20_000, &pcm));
        }
        assert!(q.dropped_frames > 0 && q.len() <= 50);
        assert!(q.pop().unwrap().seq > 0);

        let mut p = PointerCoalescer::default();
        p.add(10, -5, 1000);
        p.add(20, 15, 1002);
        assert_eq!(p.poll_tail(1009), None);
        assert_eq!(p.poll_tail(1010), Some((30, 10)));
        assert_eq!(p.poll_tail(1026), Some((30, 10)));

        let mut g = InputSafetyGuard::default();
        g.set_key(4, true);
        g.set_mod(0x02, true);
        g.set_button(0x01, true);
        let (mut ks, mut ms, mut bs) = (0u32, 0u32, 0u32);
        assert_eq!(g.release_all(|k| ks += u32::from(k), |m| ms += u32::from(m) * 1000, |b| bs += u32::from(b) * 100_000), 3);
        assert_eq!(ks + ms + bs, 102_004);
        assert!(!g.any_held());
    }
}
