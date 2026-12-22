// Pure zero-dependency ESM cryptographic primitives for @verylink/web:
// - RFC 7693 BLAKE2b (unkeyed & keyed MAC)
// - RFC 8439 ChaCha20-Poly1305 AEAD (constant-time tag verify)
// - RFC 7748 X25519 (BigInt constant-step Montgomery ladder)
// - Noise_XXpsk3_25519_ChaChaPoly_BLAKE2b (Noise Rev 34 §5.2 & §9.2)
// - Wire-compatible 160-bit Crockford Group PSK & AWDL/BLE privacy hint

const MASK64 = 0xffffffffffffffffn;
const MASK32 = 0xffffffffn;
const P25519 = (1n << 255n) - 19n;

export function zeroize(buf) {
  if (buf && typeof buf.fill === 'function') buf.fill(0);
}

export function ctEq(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function isNonZero(buf) {
  if (!(buf instanceof Uint8Array) || buf.length === 0) return false;
  let acc = 0;
  for (let i = 0; i < buf.length; i++) acc |= buf[i];
  return acc !== 0;
}

export function hexToBytes(hex) {
  if (typeof hex !== 'string' || (hex.length & 1) !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error('invalid hex');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function bytesToHex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}

// ---- RFC 7693 BLAKE2b ----

const B2B_IV = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
];
const B2B_SIGMA = [
  [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],
  [14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3],
  [11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4],
  [7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8],
  [9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13],
  [2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9],
  [12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11],
  [13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10],
  [6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5],
  [10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0],
  [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],
  [14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3],
];

function rotr64(x, n) {
  return ((x >> n) | (x << (64n - n))) & MASK64;
}

export function blake2b(input, outlen = 64, key = null) {
  if (outlen < 1 || outlen > 64) throw new Error('blake2b outlen 1..64');
  const klen = key ? key.length : 0;
  if (klen > 64) throw new Error('blake2b key <= 64');
  const h = B2B_IV.slice();
  h[0] ^= 0x01010000n ^ (BigInt(klen) << 8n) ^ BigInt(outlen);

  let data;
  if (klen > 0) {
    data = new Uint8Array(128 + input.length);
    data.set(key, 0);
    data.set(input, 128);
  } else {
    data = input;
  }

  const m = new Array(16);
  const v = new Array(16);
  const compress = (blk, t0, t1, last) => {
    for (let i = 0; i < 16; i++) {
      const o = i * 8;
      m[i] = BigInt(blk[o]) | (BigInt(blk[o+1]) << 8n) | (BigInt(blk[o+2]) << 16n) |
             (BigInt(blk[o+3]) << 24n) | (BigInt(blk[o+4]) << 32n) | (BigInt(blk[o+5]) << 40n) |
             (BigInt(blk[o+6]) << 48n) | (BigInt(blk[o+7]) << 56n);
    }
    for (let i = 0; i < 8; i++) { v[i] = h[i]; v[i + 8] = B2B_IV[i]; }
    v[12] ^= t0;
    v[13] ^= t1;
    if (last) v[14] ^= MASK64;

    const G = (a, b, c, d, x, y) => {
      v[a] = (v[a] + v[b] + x) & MASK64; v[d] = rotr64(v[d] ^ v[a], 32n);
      v[c] = (v[c] + v[d]) & MASK64;     v[b] = rotr64(v[b] ^ v[c], 24n);
      v[a] = (v[a] + v[b] + y) & MASK64; v[d] = rotr64(v[d] ^ v[a], 16n);
      v[c] = (v[c] + v[d]) & MASK64;     v[b] = rotr64(v[b] ^ v[c], 63n);
    };
    for (let r = 0; r < 12; r++) {
      const s = B2B_SIGMA[r];
      G(0,4,8,12,m[s[0]],m[s[1]]);  G(1,5,9,13,m[s[2]],m[s[3]]);
      G(2,6,10,14,m[s[4]],m[s[5]]); G(3,7,11,15,m[s[6]],m[s[7]]);
      G(0,5,10,15,m[s[8]],m[s[9]]); G(1,6,11,12,m[s[10]],m[s[11]]);
      G(2,7,8,13,m[s[12]],m[s[13]]); G(3,4,9,14,m[s[14]],m[s[15]]);
    }
    for (let i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
  };

  let offset = 0;
  let total = 0n;
  const blk = new Uint8Array(128);
  while (data.length - offset > 128) {
    blk.set(data.subarray(offset, offset + 128));
    offset += 128;
    total += 128n;
    compress(blk, total & MASK64, total >> 64n, false);
  }
  blk.fill(0);
  const rem = data.length - offset;
  if (rem > 0) blk.set(data.subarray(offset));
  total += BigInt(rem);
  compress(blk, total & MASK64, total >> 64n, true);
  zeroize(blk);
  if (klen > 0) zeroize(data);

  const out = new Uint8Array(outlen);
  for (let i = 0; i < outlen; i++) out[i] = Number((h[i >> 3] >> BigInt((i & 7) * 8)) & 0xffn);
  return out;
}

// ---- RFC 8439 ChaCha20-Poly1305 ----

function rotl32(x, n) { return ((x << n) | (x >>> (32 - n))) >>> 0; }
function u32le(b, o) { return (b[o] | (b[o+1] << 8) | (b[o+2] << 16) | (b[o+3] << 24)) >>> 0; }

function chacha20Block(key, counter, nonce) {
  const s = new Uint32Array(16);
  s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
  for (let i = 0; i < 8; i++) s[4 + i] = u32le(key, i * 4);
  s[12] = counter >>> 0;
  s[13] = u32le(nonce, 0); s[14] = u32le(nonce, 4); s[15] = u32le(nonce, 8);
  const x = s.slice();
  const qr = (a, b, c, d) => {
    x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl32(x[d] ^ x[a], 16);
    x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl32(x[b] ^ x[c], 12);
    x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl32(x[d] ^ x[a], 8);
    x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl32(x[b] ^ x[c], 7);
  };
  for (let i = 0; i < 10; i++) {
    qr(0,4,8,12); qr(1,5,9,13); qr(2,6,10,14); qr(3,7,11,15);
    qr(0,5,10,15); qr(1,6,11,12); qr(2,7,8,13); qr(3,4,9,14);
  }
  const out = new Uint8Array(64);
  for (let i = 0; i < 16; i++) {
    const w = (x[i] + s[i]) >>> 0;
    out[i*4] = w & 0xff; out[i*4+1] = (w >>> 8) & 0xff;
    out[i*4+2] = (w >>> 16) & 0xff; out[i*4+3] = (w >>> 24) & 0xff;
  }
  s.fill(0); x.fill(0);
  return out;
}

function bytesToLeBigInt(b) {
  let v = 0n;
  for (let i = b.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i]);
  return v;
}

function poly1305Tag(otk, aad, ct) {
  const P130 = (1n << 130n) - 5n;
  const rBytes = otk.slice(0, 16);
  rBytes[3] &= 15; rBytes[7] &= 15; rBytes[11] &= 15; rBytes[15] &= 15;
  rBytes[4] &= 252; rBytes[8] &= 252; rBytes[12] &= 252;
  const r = bytesToLeBigInt(rBytes);
  const s = bytesToLeBigInt(otk.subarray(16, 32));
  zeroize(rBytes);

  let acc = 0n;
  const feed = (buf) => {
    for (let o = 0; o < buf.length; o += 16) {
      const end = Math.min(o + 16, buf.length);
      const blk = new Uint8Array(16);
      blk.set(buf.subarray(o, end));
      const n = bytesToLeBigInt(blk) | (1n << 128n);
      acc = ((acc + n) * r) % P130;
    }
  };
  feed(aad);
  feed(ct);
  const lens = new Uint8Array(16);
  const dv = new DataView(lens.buffer);
  dv.setBigUint64(0, BigInt(aad.length), true);
  dv.setBigUint64(8, BigInt(ct.length), true);
  acc = ((acc + (bytesToLeBigInt(lens) | (1n << 128n))) * r) % P130;
  const mac = (acc + s) & ((1n << 128n) - 1n);
  const tag = new Uint8Array(16);
  for (let i = 0; i < 16; i++) tag[i] = Number((mac >> BigInt(i * 8)) & 0xffn);
  return tag;
}

export function aeadSeal(key, nonce, aad, pt) {
  if (key.length !== 32 || nonce.length !== 12) throw new Error('invalid key/nonce');
  const out = new Uint8Array(pt.length + 16);
  let ctr = 1;
  for (let o = 0; o < pt.length; o += 64) {
    const ks = chacha20Block(key, ctr++, nonce);
    const n = Math.min(64, pt.length - o);
    for (let i = 0; i < n; i++) out[o + i] = pt[o + i] ^ ks[i];
    zeroize(ks);
  }
  const blk0 = chacha20Block(key, 0, nonce);
  const tag = poly1305Tag(blk0.subarray(0, 32), aad, out.subarray(0, pt.length));
  zeroize(blk0);
  out.set(tag, pt.length);
  return out;
}

export function aeadOpen(key, nonce, aad, ctAndTag) {
  if (key.length !== 32 || nonce.length !== 12 || ctAndTag.length < 16) return null;
  const ctLen = ctAndTag.length - 16;
  const ct = ctAndTag.subarray(0, ctLen);
  const tag = ctAndTag.subarray(ctLen);
  const blk0 = chacha20Block(key, 0, nonce);
  const expect = poly1305Tag(blk0.subarray(0, 32), aad, ct);
  zeroize(blk0);
  const ok = ctEq(expect, tag);
  zeroize(expect);
  if (!ok) return null;
  const pt = new Uint8Array(ctLen);
  let ctr = 1;
  for (let o = 0; o < ctLen; o += 64) {
    const ks = chacha20Block(key, ctr++, nonce);
    const n = Math.min(64, ctLen - o);
    for (let i = 0; i < n; i++) pt[o + i] = ct[o + i] ^ ks[i];
    zeroize(ks);
  }
  return pt;
}

// ---- RFC 7748 X25519 ----

function modP(a) { const r = a % P25519; return r >= 0n ? r : r + P25519; }
function powMod(base, exp) {
  let res = 1n, b = modP(base), e = exp;
  while (e > 0n) {
    if (e & 1n) res = (res * b) % P25519;
    b = (b * b) % P25519;
    e >>= 1n;
  }
  return res;
}

export function x25519(scalarBytes, uBytes) {
  if (scalarBytes.length !== 32 || uBytes.length !== 32) throw new Error('x25519 32B');
  const kBytes = scalarBytes.slice();
  kBytes[0] &= 248; kBytes[31] = (kBytes[31] & 127) | 64;
  const k = bytesToLeBigInt(kBytes);
  zeroize(kBytes);
  const uCopy = uBytes.slice();
  uCopy[31] &= 127;
  const x1 = modP(bytesToLeBigInt(uCopy));

  let x2 = 1n, z2 = 0n, x3 = x1, z3 = 1n, swap = 0n;
  for (let t = 254; t >= 0; t--) {
    const kt = (k >> BigInt(t)) & 1n;
    swap ^= kt;
    if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
    swap = kt;
    const A = modP(x2 + z2), AA = modP(A * A);
    const B = modP(x2 - z2), BB = modP(B * B);
    const E = modP(AA - BB);
    const C = modP(x3 + z3), D = modP(x3 - z3);
    const DA = modP(D * A), CB = modP(C * B);
    x3 = modP((DA + CB) * (DA + CB));
    z3 = modP(x1 * modP((DA - CB) * (DA - CB)));
    x2 = modP(AA * BB);
    z2 = modP(E * modP(AA + 121665n * E));
  }
  if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
  const res = modP(x2 * powMod(z2, P25519 - 2n));
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = Number((res >> BigInt(i * 8)) & 0xffn);
  return isNonZero(out) ? out : null;
}

export function x25519PublicKey(priv) {
  const base = new Uint8Array(32);
  base[0] = 9;
  const pub = x25519(priv, base);
  if (!pub) throw new Error('invalid x25519 private key');
  return pub;
}

// ---- Noise_XXpsk3_25519_ChaChaPoly_BLAKE2b (Noise Rev 34 §5.2 & §9.2) ----

const NOISE_PROTO = new TextEncoder().encode('Noise_XXpsk3_25519_ChaChaPoly_BLAKE2b');

function concat(...arrs) {
  const total = arrs.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(total);
  let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
}

function hmacBlake2b(key, data) {
  const kb = new Uint8Array(128);
  kb.set(key.length > 128 ? blake2b(key, 64) : key);
  const ipad = new Uint8Array(128), opad = new Uint8Array(128);
  for (let i = 0; i < 128; i++) { ipad[i] = kb[i] ^ 0x36; opad[i] = kb[i] ^ 0x5c; }
  const ih = blake2b(concat(ipad, data), 64);
  const out = blake2b(concat(opad, ih), 64);
  zeroize(kb); zeroize(ipad); zeroize(opad); zeroize(ih);
  return out;
}

function hkdf3(ck, ikm) {
  const temp = hmacBlake2b(ck, ikm);
  const o1 = hmacBlake2b(temp, new Uint8Array([1]));
  const o2 = hmacBlake2b(temp, concat(o1, new Uint8Array([2])));
  const o3 = hmacBlake2b(temp, concat(o2, new Uint8Array([3])));
  zeroize(temp);
  return [o1, o2, o3];
}

function noiseNonce(n) {
  const out = new Uint8Array(12);
  new DataView(out.buffer).setBigUint64(4, BigInt(n), true);
  return out;
}

export class NoiseTransportCipher {
  constructor(sendKey, recvKey) {
    this._sk = sendKey.slice();
    this._rk = recvKey.slice();
    this._sn = 0n;
    this._maxRn = 0n;
    this._win = 0n;
    this._closed = false;
  }

  encrypt(aad, pt) {
    if (this._closed || this._sn === MASK64) throw new Error('cipher closed/exhausted');
    const n = this._sn++;
    return { nonce: n, ciphertext: aeadSeal(this._sk, noiseNonce(n), aad, pt) };
  }

  decrypt(nonceBig, aad, ctAndTag) {
    const n = BigInt(nonceBig);
    /* Strictly reject n >= MASK64 (prevents DataView.setBigUint64 mod 2^64 wraparound replay!) */
    if (this._closed || n < 0n || n >= MASK64) return null;
    if (n <= this._maxRn) {
      const diff = this._maxRn - n;
      if (diff >= 64n || ((this._win >> diff) & 1n) !== 0n) return null;
    }
    const pt = aeadOpen(this._rk, noiseNonce(n), aad, ctAndTag);
    if (!pt) return null;
    if (n > this._maxRn) {
      const shift = n - this._maxRn;
      this._win = shift >= 64n ? 1n : (((this._win << shift) | 1n) & MASK64);
      this._maxRn = n;
    } else {
      this._win |= 1n << (this._maxRn - n);
    }
    return pt;
  }

  close() {
    this._closed = true;
    zeroize(this._sk);
    zeroize(this._rk);
  }
}

class SymState {
  constructor(prologue) {
    this.h = new Uint8Array(64);
    this.h.set(NOISE_PROTO); // 37B <= 64B => right zero-padded per Noise Rev 34 §5.2
    this.ck = this.h.slice();
    this.k = null;
    this.n = 0n;
    this.mixHash(prologue);
  }
  clone() {
    const c = Object.create(SymState.prototype);
    c.h = this.h.slice(); c.ck = this.ck.slice();
    c.k = this.k ? this.k.slice() : null; c.n = this.n;
    return c;
  }
  mixHash(d) { this.h = blake2b(concat(this.h, d), 64); }
  mixKey(ikm) {
    const [ck, tk] = hkdf3(this.ck, ikm);
    zeroize(this.ck); this.ck = ck;
    if (this.k) zeroize(this.k);
    this.k = tk.slice(0, 32); zeroize(tk);
    this.n = 0n;
  }
  mixKeyAndHash(ikm) {
    const [ck, th, tk] = hkdf3(this.ck, ikm);
    zeroize(this.ck); this.ck = ck;
    this.mixHash(th); zeroize(th);
    if (this.k) zeroize(this.k);
    this.k = tk.slice(0, 32); zeroize(tk);
    this.n = 0n;
  }
  encryptAndHash(pt) {
    const ct = this.k ? aeadSeal(this.k, noiseNonce(this.n++), this.h, pt) : pt.slice();
    this.mixHash(ct);
    return ct;
  }
  decryptAndHash(ct) {
    const pt = this.k ? aeadOpen(this.k, noiseNonce(this.n++), this.h, ct) : ct.slice();
    if (!pt) return null;
    this.mixHash(ct);
    return pt;
  }
  split(initiator, cCoreKeyOrder = true) {
    const [k1, k2, k3] = hkdf3(this.ck, new Uint8Array(0));
    const a = k1.slice(0, 32), b = k2.slice(0, 32);
    zeroize(k1); zeroize(k2); zeroize(k3);
    /* cCoreKeyOrder=true aligns byte-for-byte with src/crypto/noise.c:363 & peerlink_v2_golden.txt
     * (initiator sends with k2, receives with k1); set false for Noise Rev 34 §5.2 default. */
    const cipher = cCoreKeyOrder
      ? (initiator ? new NoiseTransportCipher(b, a) : new NoiseTransportCipher(a, b))
      : (initiator ? new NoiseTransportCipher(a, b) : new NoiseTransportCipher(b, a));
    zeroize(a); zeroize(b);
    return cipher;
  }
  wipe() { zeroize(this.h); zeroize(this.ck); if (this.k) zeroize(this.k); }
}

export class NoiseXXpsk3Handshake {
  constructor({ initiator, prologue = new Uint8Array(0), staticPriv, ephemeralPriv, psk, cCoreKeyOrder = true }) {
    if (!(staticPriv instanceof Uint8Array) || staticPriv.length !== 32) throw new Error('staticPriv must be 32B');
    if (!(ephemeralPriv instanceof Uint8Array) || ephemeralPriv.length !== 32) throw new Error('ephemeralPriv must be 32B');
    if (!(psk instanceof Uint8Array) || psk.length !== 32) throw new Error('psk must be 32B');
    this.initiator = Boolean(initiator);
    this._cCoreKeyOrder = Boolean(cCoreKeyOrder);
    this._sym = new SymState(prologue);
    this._sPriv = staticPriv.slice();
    this.staticPub = x25519PublicKey(this._sPriv);
    this._ePriv = ephemeralPriv.slice();
    this.ephemeralPub = x25519PublicKey(this._ePriv);
    this._psk = psk.slice();
    this.remoteStaticPub = null;
    this._re = null;
    this.step = 0;
  }

  writeMsg1(payload = new Uint8Array(0)) {
    if (!this.initiator || this.step !== 0) throw new Error('bad step');
    const sym = this._sym.clone();
    sym.mixHash(this.ephemeralPub);
    sym.mixKey(this.ephemeralPub); // PSK mode §9.2
    const body = sym.encryptAndHash(payload);
    this._sym.wipe(); this._sym = sym; this.step = 1;
    return concat(this.ephemeralPub, body);
  }

  readMsg1(msg) {
    if (this.initiator || this.step !== 0 || msg.length < 48) return null;
    const re = msg.slice(0, 32);
    const sym = this._sym.clone();
    sym.mixHash(re);
    sym.mixKey(re);
    const pt = sym.decryptAndHash(msg.subarray(32));
    if (!pt) { sym.wipe(); return null; }
    this._sym.wipe(); this._sym = sym; this._re = re; this.step = 1;
    return pt;
  }

  writeMsg2(payload = new Uint8Array(0)) {
    if (this.initiator || this.step !== 1 || !this._re) throw new Error('bad step');
    const sym = this._sym.clone();
    sym.mixHash(this.ephemeralPub);
    sym.mixKey(this.ephemeralPub);
    const ee = x25519(this._ePriv, this._re);
    if (!ee) { sym.wipe(); return null; }
    sym.mixKey(ee); zeroize(ee);
    const encS = sym.encryptAndHash(this.staticPub);
    const es = x25519(this._sPriv, this._re);
    if (!es) { sym.wipe(); return null; }
    sym.mixKey(es); zeroize(es);
    const encP = sym.encryptAndHash(payload);
    this._sym.wipe(); this._sym = sym; this.step = 2;
    return concat(this.ephemeralPub, encS, encP);
  }

  readMsg2(msg) {
    if (!this.initiator || this.step !== 1 || msg.length < 96) return null;
    const re = msg.slice(0, 32);
    const sym = this._sym.clone();
    sym.mixHash(re);
    sym.mixKey(re);
    const ee = x25519(this._ePriv, re);
    if (!ee) { sym.wipe(); return null; }
    sym.mixKey(ee); zeroize(ee);
    const rs = sym.decryptAndHash(msg.subarray(32, 80));
    if (!rs || rs.length !== 32) { sym.wipe(); return null; }
    const es = x25519(this._ePriv, rs);
    if (!es) { sym.wipe(); return null; }
    sym.mixKey(es); zeroize(es);
    const pt = sym.decryptAndHash(msg.subarray(80));
    if (!pt) { sym.wipe(); return null; }
    this._sym.wipe(); this._sym = sym; this._re = re; this.remoteStaticPub = rs; this.step = 2;
    return pt;
  }

  writeMsg3AndSplit(payload = new Uint8Array(0)) {
    if (!this.initiator || this.step !== 2 || !this._re) throw new Error('bad step');
    const sym = this._sym.clone();
    const encS = sym.encryptAndHash(this.staticPub);
    const se = x25519(this._sPriv, this._re);
    if (!se) { sym.wipe(); return null; }
    sym.mixKey(se); zeroize(se);
    sym.mixKeyAndHash(this._psk);
    const encP = sym.encryptAndHash(payload);
    const cipher = sym.split(true, this._cCoreKeyOrder);
    this._sym.wipe(); sym.wipe(); zeroize(this._sPriv); zeroize(this._ePriv); zeroize(this._psk);
    this.step = 3;
    return { message: concat(encS, encP), cipher };
  }

  readMsg3AndSplit(msg) {
    if (this.initiator || this.step !== 2 || msg.length < 64) return null;
    const sym = this._sym.clone();
    const rs = sym.decryptAndHash(msg.subarray(0, 48));
    if (!rs || rs.length !== 32) { sym.wipe(); return null; }
    const se = x25519(this._ePriv, rs);
    if (!se) { sym.wipe(); return null; }
    sym.mixKey(se); zeroize(se);
    sym.mixKeyAndHash(this._psk);
    const pt = sym.decryptAndHash(msg.subarray(48));
    if (!pt) { sym.wipe(); return null; }
    const cipher = sym.split(false, this._cCoreKeyOrder);
    this.remoteStaticPub = rs;
    this._sym.wipe(); sym.wipe(); zeroize(this._sPriv); zeroize(this._ePriv); zeroize(this._psk);
    this.step = 3;
    return { payload: pt, cipher };
  }

  wipe() {
    this._sym.wipe();
    zeroize(this._sPriv);
    zeroize(this._ePriv);
    zeroize(this._psk);
  }
}

export function nearMakeHint(staticPub, salt) {
  if (staticPub.length !== 32 || salt.length !== 8) throw new Error('invalid hint args');
  return blake2b(concat(new TextEncoder().encode('vlink-near-hint-v1'), staticPub, salt), 16);
}
