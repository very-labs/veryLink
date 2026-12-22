//! Pure-safe RFC 7693 BLAKE2b implementation (1..=64 byte digest, optional 0..=64 byte key).

use crate::ct::zeroize_slice;

const IV: [u64; 8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
];

const SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

#[derive(Debug)]
pub struct Blake2b {
    h: [u64; 8],
    t: [u64; 2],
    buf: [u8; 128],
    buflen: usize,
    outlen: usize,
}

impl Drop for Blake2b {
    #[inline(never)]
    fn drop(&mut self) {
        zeroize_slice(&mut self.buf);
        for w in &mut self.h {
            *w = 0u64;
        }
        std::hint::black_box(&mut self.h);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl Blake2b {
    pub fn new(outlen: usize) -> Self {
        Self::new_keyed(outlen, &[])
    }

    pub fn new_keyed(outlen: usize, key: &[u8]) -> Self {
        assert!((1..=64).contains(&outlen), "BLAKE2b outlen must be 1..=64");
        assert!(key.len() <= 64, "BLAKE2b key must be <= 64 bytes");
        let mut h = IV;
        h[0] ^= 0x0101_0000 ^ ((key.len() as u64) << 8) ^ (outlen as u64);
        let mut st = Self { h, t: [0, 0], buf: [0u8; 128], buflen: 0, outlen };
        if !key.is_empty() {
            let mut block = [0u8; 128];
            block[..key.len()].copy_from_slice(key);
            st.update(&block);
            zeroize_slice(&mut block);
        }
        st
    }

    fn compress(&mut self, block: &[u8; 128], last: bool) {
        let mut m = [0u64; 16];
        for (i, slot) in m.iter_mut().enumerate() {
            let off = i * 8;
            *slot = u64::from_le_bytes(block[off..off + 8].try_into().unwrap());
        }
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..16].copy_from_slice(&IV);
        v[12] ^= self.t[0];
        v[13] ^= self.t[1];
        if last {
            v[14] = !v[14];
        }

        #[inline(always)]
        fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(32);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(24);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(63);
        }

        for s in &SIGMA {
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
        m.fill(0);
        v.fill(0);
        std::hint::black_box(&mut m);
        std::hint::black_box(&mut v);
    }

    fn inc_counter(&mut self, n: u64) {
        let (next, overflow) = self.t[0].overflowing_add(n);
        self.t[0] = next;
        if overflow {
            self.t[1] = self.t[1].wrapping_add(1);
        }
    }

    pub fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.buflen == 128 {
                self.inc_counter(128);
                let mut blk = self.buf;
                self.compress(&blk, false);
                zeroize_slice(&mut blk);
                self.buflen = 0;
            }
            let take = (128 - self.buflen).min(input.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&input[..take]);
            self.buflen += take;
            input = &input[take..];
        }
    }

    pub fn finalize_into(mut self, out: &mut [u8]) {
        assert_eq!(out.len(), self.outlen);
        self.inc_counter(self.buflen as u64);
        self.buf[self.buflen..].fill(0);
        let mut blk = self.buf;
        self.compress(&blk, true);
        zeroize_slice(&mut blk);
        let mut raw = [0u8; 64];
        for i in 0..8 {
            raw[i * 8..i * 8 + 8].copy_from_slice(&self.h[i].to_le_bytes());
        }
        out.copy_from_slice(&raw[..self.outlen]);
        zeroize_slice(&mut raw);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7693_blake2b_512_abc_vector() {
        // Official RFC 7693 Appendix A test vector for BLAKE2b-512("abc")
        let mut h = Blake2b::new(64);
        h.update(b"abc");
        let mut out = [0u8; 64];
        h.finalize_into(&mut out);
        let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
    }
}
