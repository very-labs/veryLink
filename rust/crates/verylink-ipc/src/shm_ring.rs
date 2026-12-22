//! 100% safe Rust lock-free SPSC ring buffer (`#[forbid(unsafe_code)]`):
//! - Uses `AtomicU32` with `#[repr(C, align(128))]` true Apple Silicon / x86-64 cache-line separation.
//! - Enforces Single-Producer / Single-Consumer at **compile time** via non-`Clone`
//!   `ShmRingProducer<'a>` (`push(&mut self)`) & `ShmRingConsumer<'a>` (`pop(&mut self)`).
//! - Caches validated `capacity` & `mask` privately (immune to untrusted SHM header TOCTOU).

use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};

pub const SHM_MAGIC: u32 = 0x564C_534D;
pub const SHM_VERSION: u32 = 1;
pub const IPC_HDR_LEN: usize = 6;
pub const IPC_MAX_FRAME: usize = 1 << 20;

#[repr(C, align(128))]
#[derive(Debug)]
pub struct ShmRingHdr {
    pub magic: AtomicU32,
    pub version: AtomicU32,
    pub capacity: AtomicU32,
    pub mask: AtomicU32,
    pub write_pos: AtomicU32,
    _pad0: [u32; 27], // Places `read_pos` at exact byte offset 128 (separate cache line!)
    pub read_pos: AtomicU32,
    _pad1: [u32; 31],
}

const _: () = assert!(std::mem::size_of::<ShmRingHdr>() == 256);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShmRingError {
    Oversize,
    Corrupt,
    BufferTooSmall(usize),
}

#[derive(Debug)]
pub struct ShmRingBacking {
    hdr: ShmRingHdr,
    data: Vec<AtomicU8>,
}

impl ShmRingBacking {
    pub fn new(capacity_pow2: u32) -> Option<Self> {
        if capacity_pow2 < 4096 || !capacity_pow2.is_power_of_two() {
            return None;
        }
        let hdr = ShmRingHdr {
            magic: AtomicU32::new(0),
            version: AtomicU32::new(SHM_VERSION),
            capacity: AtomicU32::new(capacity_pow2),
            mask: AtomicU32::new(capacity_pow2 - 1),
            write_pos: AtomicU32::new(0),
            _pad0: [0; 27],
            read_pos: AtomicU32::new(0),
            _pad1: [0; 31],
        };
        let mut data = Vec::with_capacity(capacity_pow2 as usize);
        for _ in 0..capacity_pow2 {
            data.push(AtomicU8::new(0));
        }
        hdr.magic.store(SHM_MAGIC, Ordering::Release);
        Some(Self { hdr, data })
    }

    /// Split into an exclusive non-`Clone` `(Producer, Consumer)` pair enforced at compile time.
    pub fn split(&mut self) -> Option<(ShmRingProducer<'_>, ShmRingConsumer<'_>)> {
        if self.hdr.magic.load(Ordering::Acquire) != SHM_MAGIC {
            return None;
        }
        let ver = self.hdr.version.load(Ordering::Relaxed);
        let cap = self.hdr.capacity.load(Ordering::Relaxed);
        let msk = self.hdr.mask.load(Ordering::Relaxed);
        if ver != SHM_VERSION || cap < 4096 || !cap.is_power_of_two() || msk != cap - 1 || self.data.len() < cap as usize {
            return None;
        }
        let slice = &self.data[..cap as usize];
        Some((
            ShmRingProducer { hdr: &self.hdr, data: slice, capacity: cap, mask: msk },
            ShmRingConsumer { hdr: &self.hdr, data: slice, capacity: cap, mask: msk },
        ))
    }
}

/// Exclusive SPSC producer handle (intentionally `!Clone`, `!Copy`, takes `&mut self`).
#[derive(Debug)]
pub struct ShmRingProducer<'a> {
    hdr: &'a ShmRingHdr,
    data: &'a [AtomicU8],
    capacity: u32,
    mask: u32,
}

/// Exclusive SPSC consumer handle (intentionally `!Clone`, `!Copy`, takes `&mut self`).
#[derive(Debug)]
pub struct ShmRingConsumer<'a> {
    hdr: &'a ShmRingHdr,
    data: &'a [AtomicU8],
    capacity: u32,
    mask: u32,
}

impl<'a> ShmRingProducer<'a> {
    /// Fail-closed free bytes (`0` if shared indices are corrupt).
    pub fn writable(&self) -> u32 {
        let w = self.hdr.write_pos.load(Ordering::Relaxed);
        let r = self.hdr.read_pos.load(Ordering::Acquire);
        let used = w.wrapping_sub(r);
        self.capacity.saturating_sub(used)
    }

    fn copy_in(&self, pos: u32, src: &[u8]) {
        for (i, &b) in src.iter().enumerate() {
            let idx = (pos.wrapping_add(i as u32) & self.mask) as usize;
            self.data[idx].store(b, Ordering::Relaxed);
        }
    }

    pub fn push(&mut self, lane: u8, msg_type: u8, payload: &[u8]) -> Result<bool, ShmRingError> {
        if payload.len() > IPC_MAX_FRAME {
            return Err(ShmRingError::Oversize);
        }
        let need = u32::try_from(IPC_HDR_LEN + payload.len()).map_err(|_| ShmRingError::Oversize)?;
        if need > self.capacity {
            return Err(ShmRingError::Oversize);
        }
        let w = self.hdr.write_pos.load(Ordering::Relaxed);
        let r = self.hdr.read_pos.load(Ordering::Acquire);
        let used = w.wrapping_sub(r);
        if used > self.capacity {
            return Err(ShmRingError::Corrupt);
        }
        if used > self.capacity - need {
            return Ok(false);
        }
        let mut hdr = [0u8; IPC_HDR_LEN];
        hdr[0] = lane;
        hdr[1] = msg_type;
        hdr[2..6].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        self.copy_in(w, &hdr);
        if !payload.is_empty() {
            self.copy_in(w.wrapping_add(IPC_HDR_LEN as u32), payload);
        }
        self.hdr.write_pos.store(w.wrapping_add(need), Ordering::Release);
        Ok(true)
    }
}

impl<'a> ShmRingConsumer<'a> {
    pub fn readable(&self) -> u32 {
        let w = self.hdr.write_pos.load(Ordering::Acquire);
        let r = self.hdr.read_pos.load(Ordering::Relaxed);
        let used = w.wrapping_sub(r);
        if used <= self.capacity { used } else { 0 }
    }

    fn copy_out(&self, pos: u32, dst: &mut [u8]) {
        for (i, slot) in dst.iter_mut().enumerate() {
            let idx = (pos.wrapping_add(i as u32) & self.mask) as usize;
            *slot = self.data[idx].load(Ordering::Relaxed);
        }
    }

    pub fn pop(&mut self, out: &mut [u8]) -> Result<Option<(u8, u8, usize)>, ShmRingError> {
        let w = self.hdr.write_pos.load(Ordering::Acquire);
        let r = self.hdr.read_pos.load(Ordering::Relaxed);
        let avail = w.wrapping_sub(r);
        if avail > self.capacity {
            return Err(ShmRingError::Corrupt);
        }
        if (avail as usize) < IPC_HDR_LEN {
            return Ok(None);
        }
        let mut hdr = [0u8; IPC_HDR_LEN];
        self.copy_out(r, &mut hdr);
        let len = u32::from_be_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]) as usize;
        if len > IPC_MAX_FRAME || len > (self.capacity as usize - IPC_HDR_LEN) || len > (avail as usize - IPC_HDR_LEN) {
            return Err(ShmRingError::Corrupt);
        }
        if len > out.len() {
            return Err(ShmRingError::BufferTooSmall(len));
        }
        if len > 0 {
            self.copy_out(r.wrapping_add(IPC_HDR_LEN as u32), &mut out[..len]);
        }
        self.hdr.read_pos.store(r.wrapping_add((IPC_HDR_LEN + len) as u32), Ordering::Release);
        Ok(Some((hdr[0], hdr[1], len)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_spsc_wraparound_and_tamper_resistance() {
        let mut backing = ShmRingBacking::new(4096).unwrap();
        let (mut prod, mut cons) = backing.split().unwrap();

        std::thread::scope(|s| {
            s.spawn(move || {
                for i in 0..200u32 {
                    let msg = vec![(i & 0xff) as u8; 180];
                    while !prod.push(0x02, 0x20, &msg).unwrap() {
                        std::thread::yield_now();
                    }
                }
            });
            let mut buf = [0u8; 256];
            for i in 0..200u32 {
                loop {
                    if let Some((lane, mt, len)) = cons.pop(&mut buf).unwrap() {
                        assert_eq!((lane, mt, len), (0x02, 0x20, 180));
                        assert!(buf[..len].iter().all(|&b| b == (i & 0xff) as u8));
                        break;
                    }
                    std::thread::yield_now();
                }
            }
        });

        // Corrupting shared header capacity/mask after attach cannot cause OOB; corrupt indices fail-closed
        let (mut prod2, mut cons2) = backing.split().unwrap();
        prod2.hdr.mask.store(u32::MAX, Ordering::Relaxed);
        prod2.hdr.capacity.store(1, Ordering::Relaxed);
        let mut buf = [0u8; 32];
        assert_eq!(prod2.push(1, 2, b"safe"), Ok(true));
        assert_eq!(cons2.pop(&mut buf), Ok(Some((1, 2, 4))));
        prod2.hdr.write_pos.store(cons2.hdr.read_pos.load(Ordering::Relaxed).wrapping_add(9999), Ordering::Relaxed);
        assert_eq!(prod2.writable(), 0); // Fail-closed on corrupt indices!
    }
}
