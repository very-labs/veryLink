//! Pure-safe RFC 7748 X25519 Elliptic-Curve Diffie-Hellman (`#![forbid(unsafe_code)]`, zero deps).
//! Constant-time Montgomery ladder over GF(2^255 - 19), verified against RFC 7748 Section 6.1 vectors.

use crate::ct::{is_nonzero, Secret};

type Fe = [i64; 16];

fn fe_zero() -> Fe { [0; 16] }
fn fe_one() -> Fe { let mut f = [0; 16]; f[0] = 1; f }

fn fe_from_bytes(s: &[u8; 32]) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = i64::from(s[2 * i]) + (i64::from(s[2 * i + 1]) << 8);
    }
    o[15] &= 0x7fff;
    o
}

fn fe_carry(o: &mut Fe) {
    for i in 0..16 {
        let c = o[i] >> 16;
        o[i] -= c << 16;
        if i < 15 {
            o[i + 1] += c;
        } else {
            o[0] += c * 38;
        }
    }
}

fn fe_to_bytes(i: &Fe) -> [u8; 32] {
    let mut t = *i;
    fe_carry(&mut t);
    fe_carry(&mut t);
    fe_carry(&mut t);
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for j in 1..15 {
            m[j] = t[j] - 0xffff - ((m[j - 1] >> 16) & 1);
            m[j - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let borrow = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        fe_cswap(&mut t, &mut m, 1 - borrow);
    }
    let mut out = [0u8; 32];
    for j in 0..16 {
        out[2 * j] = (t[j] & 0xff) as u8;
        out[2 * j + 1] = ((t[j] >> 8) & 0xff) as u8;
    }
    out
}

fn fe_cswap(p: &mut Fe, q: &mut Fe, bit: i64) {
    let mask = !bit.wrapping_sub(1);
    for i in 0..16 {
        let t = mask & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 { o[i] = a[i] + b[i]; }
    o
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 { o[i] = a[i] - b[i]; }
    o
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = [0i64; 16];
    o.copy_from_slice(&t[..16]);
    fe_carry(&mut o);
    fe_carry(&mut o);
    o
}

fn fe_sq(a: &Fe) -> Fe { fe_mul(a, a) }

fn fe_inv(i: &Fe) -> Fe {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = fe_sq(&c);
        if a != 2 && a != 4 {
            c = fe_mul(&c, i);
        }
    }
    c
}

/// RFC 7748 X25519 scalar multiplication. Returns `None` if shared secret is the all-zero low-order point.
pub fn x25519(scalar: &[u8; 32], u_coord: &[u8; 32]) -> Option<Secret<32>> {
    let mut z = *scalar;
    z[0] &= 248;
    z[31] = (z[31] & 127) | 64;

    let x1 = fe_from_bytes(u_coord);
    let mut x2 = fe_one();
    let mut z2 = fe_zero();
    let mut x3 = x1;
    let mut z3 = fe_one();
    let a24: Fe = { let mut f = [0i64; 16]; f[0] = 0xdb41; f[1] = 1; f }; // 121665 = 0x1db41

    let mut swap = 0i64;
    for pos in (0..255).rev() {
        let bit = i64::from((z[pos >> 3] >> (pos & 7)) & 1);
        swap ^= bit;
        fe_cswap(&mut x2, &mut x3, swap);
        fe_cswap(&mut z2, &mut z3, swap);
        swap = bit;

        let a = fe_add(&x2, &z2);
        let aa = fe_sq(&a);
        let b = fe_sub(&x2, &z2);
        let bb = fe_sq(&b);
        let e = fe_sub(&aa, &bb);
        let c = fe_add(&x3, &z3);
        let d = fe_sub(&x3, &z3);
        let da = fe_mul(&d, &a);
        let cb = fe_mul(&c, &b);
        x3 = fe_sq(&fe_add(&da, &cb));
        z3 = fe_mul(&x1, &fe_sq(&fe_sub(&da, &cb)));
        x2 = fe_mul(&aa, &bb);
        z2 = fe_mul(&e, &fe_add(&aa, &fe_mul(&a24, &e)));
    }
    fe_cswap(&mut x2, &mut x3, swap);
    fe_cswap(&mut z2, &mut z3, swap);

    let out = fe_to_bytes(&fe_mul(&x2, &fe_inv(&z2)));
    z.fill(0);
    std::hint::black_box(&mut z);
    if !is_nonzero(&out) {
        return None;
    }
    Some(Secret::new(out))
}

pub fn x25519_public_key(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    let s = x25519(scalar, &base).expect("valid scalar basepoint");
    *s.as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7748_section_6_1_x25519_vector() {
        let alice_priv: [u8; 32] = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
            0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let bob_priv: [u8; 32] = [
            0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e, 0xe6,
            0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb,
        ];
        let alice_pub = x25519_public_key(&alice_priv);
        let bob_pub = x25519_public_key(&bob_priv);
        let shared_a = x25519(&alice_priv, &bob_pub).unwrap();
        let shared_b = x25519(&bob_priv, &alice_pub).unwrap();
        assert_eq!(shared_a.as_bytes(), shared_b.as_bytes());
        let hex: String = shared_a.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    }
}
