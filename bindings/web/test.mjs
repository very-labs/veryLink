import test from 'node:test';
import assert from 'node:assert/strict';
import {
  NoiseTransportCipher,
  aeadOpen,
  aeadSeal,
  blake2b,
  bytesToHex,
  nearMakeHint,
  x25519,
  x25519PublicKey,
} from './verylink-crypto.mjs';
import { VeryLinkWebSession } from './verylink-web.mjs';
import { VeryLinkFetchBridge } from './verylink-sw.mjs';

function makePairedCarriers(tap = null) {
  const makeSide = () => ({ _onFrame: null, _onClose: null, peer: null,
    onFrame(cb) { this._onFrame = cb; },
    onClose(cb) { this._onClose = cb; },
    send(bytes) {
      const copy = bytes.slice();
      if (tap) tap(copy);
      queueMicrotask(() => { if (this.peer._onFrame) this.peer._onFrame(copy); });
    },
    close() { queueMicrotask(() => { if (this.peer._onClose) this.peer._onClose(); }); },
  });
  const a = makeSide(), b = makeSide();
  a.peer = b; b.peer = a;
  return [a, b];
}

test('RFC 7693 BLAKE2b-512, RFC 8439 ChaCha20-Poly1305, RFC 7748 X25519 official vectors', () => {
  const h = blake2b(new TextEncoder().encode('abc'), 64);
  assert.equal(
    bytesToHex(h),
    'ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1' +
    '7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923'
  );
  // RFC 7693 BLAKE2b-512("") empty input vector
  assert.equal(
    bytesToHex(blake2b(new Uint8Array(0), 64)),
    '786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419' +
    'd25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce'
  );

  const key = Uint8Array.from([
    0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,
    0x90,0x91,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,0x9f,
  ]);
  const nonce = Uint8Array.from([0x07,0x00,0x00,0x00,0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47]);
  const aad = Uint8Array.from([0x50,0x51,0x52,0x53,0xc0,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7]);
  const pt = new TextEncoder().encode("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
  const ct = aeadSeal(key, nonce, aad, pt);
  assert.equal(bytesToHex(ct.subarray(ct.length - 16)), '1ae10b594f09e26a7e902ecbd0600691');
  assert.deepEqual(aeadOpen(key, nonce, aad, ct), pt);
  ct[0] ^= 1;
  assert.equal(aeadOpen(key, nonce, aad, ct), null);

  const alice = Uint8Array.from([0x77,0x07,0x6d,0x0a,0x73,0x18,0xa5,0x7d,0x3c,0x16,0xc1,0x72,0x51,0xb2,0x66,0x45,0xdf,0x4c,0x2f,0x87,0xeb,0xc0,0x99,0x2a,0xb1,0x77,0xfb,0xa5,0x1d,0xb9,0x2c,0x2a]);
  const bob = Uint8Array.from([0x5d,0xab,0x08,0x7e,0x62,0x4a,0x8a,0x4b,0x79,0xe1,0x7f,0x8b,0x83,0x80,0x0e,0xe6,0x6f,0x3b,0xb1,0x29,0x26,0x18,0xb6,0xfd,0x1c,0x2f,0x8b,0x27,0xff,0x88,0xe0,0xeb]);
  const shared = x25519(alice, x25519PublicKey(bob));
  assert.equal(bytesToHex(shared), '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742');
  assert.equal(nearMakeHint(new Uint8Array(32).fill(0x22), Uint8Array.from([1,2,3,4,5,6,7,8])).length, 16);
});

test('VeryLinkWebSession E2E Noise_XXpsk3, zero-plaintext wire, replay & MITM pin rejection', async () => {
  const wireObserved = [];
  const [cA, cB] = makePairedCarriers((frame) => wireObserved.push(frame));
  const privA = new Uint8Array(32).fill(0x11);
  const privB = new Uint8Array(32).fill(0x33);
  const psk = new Uint8Array(32).fill(0x99);
  const pubBHex = bytesToHex(x25519PublicKey(privB));
  const pubAHex = bytesToHex(x25519PublicKey(privA));

  const sessA = new VeryLinkWebSession({ carrier: cA, initiator: true, staticPriv: privA, psk, expectedPeerPubHex: pubBHex });
  const sessB = new VeryLinkWebSession({ carrier: cB, initiator: false, staticPriv: privB, psk, expectedPeerPubHex: pubAHex });

  const got = [];
  sessB.onMessage((m) => got.push(m));
  await Promise.all([sessA.connect(), sessB.connect()]);
  assert.equal(sessA.remotePublicKeyHex, pubBHex);
  assert.equal(sessB.remotePublicKeyHex, pubAHex);

  const secretText = 'TOP_SECRET_BROWSER_PAYLOAD_12345';
  sessA.send(0x01, 0x93, new TextEncoder().encode(secretText));
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(got.length, 1);
  assert.equal(got[0].lane, 0x01);
  assert.equal(got[0].msgType, 0x93);
  assert.equal(new TextDecoder().decode(got[0].payload), secretText);

  // Carrier / edge relay NEVER saw plaintext bytes!
  const wireDump = Buffer.concat(wireObserved.map((u) => Buffer.from(u))).toString('latin1');
  assert.equal(wireDump.includes(secretText), false);

  // Replaying last captured DATA frame must be dropped by anti-replay window!
  const lastFrame = wireObserved[wireObserved.length - 1];
  cB._onFrame(lastFrame);
  await new Promise((r) => setTimeout(r, 5));
  assert.equal(got.length, 1);

  sessA.close(); sessB.close();

  // Wrong pinned peer pubkey MUST reject handshake!
  const [mA, mB] = makePairedCarriers();
  const badA = new VeryLinkWebSession({ carrier: mA, initiator: true, staticPriv: privA, psk, expectedPeerPubHex: 'ff'.repeat(32) });
  const badB = new VeryLinkWebSession({ carrier: mB, initiator: false, staticPriv: privB, psk });
  await assert.rejects(() => Promise.all([badA.connect(), badB.connect()]), /mismatch|closed/);

  // Audit P1-1 regression: NoiseTransportCipher MUST reject n >= 2^64 (prevent DataView mod-2^64 replay)
  const k = new Uint8Array(32).fill(0x42);
  const cTx = new NoiseTransportCipher(k, k);
  const cRx = new NoiseTransportCipher(k, k);
  const { nonce: n0, ciphertext: ct0 } = cTx.encrypt(new Uint8Array([4]), new Uint8Array([1, 2, 3]));
  assert.equal(n0, 0n);
  assert.deepEqual(cRx.decrypt(0n, new Uint8Array([4]), ct0), new Uint8Array([1, 2, 3]));
  assert.equal(cRx.decrypt(1n << 64n, new Uint8Array([4]), ct0), null); // Blocked!
  cTx.close(); cRx.close();

  // Audit P1-2 & P1-6 regressions: unauthenticated session rejected; close() before connect() never hangs/crashes
  const [uA] = makePairedCarriers();
  assert.throws(() => new VeryLinkWebSession({ carrier: uA, initiator: true, staticPriv: privA }), /MITM/);
  const early = new VeryLinkWebSession({ carrier: uA, initiator: true, staticPriv: privA, psk });
  early.close();
  await assert.rejects(() => early.connect(), /closed/);
});

test('VeryLinkFetchBridge (Service Worker E2E HTTP over Noise_XXpsk3)', async () => {
  const [cA, cB] = makePairedCarriers();
  const privA = new Uint8Array(32).fill(0x21);
  const privB = new Uint8Array(32).fill(0x43);
  const psk = new Uint8Array(32).fill(0xaa);
  const sA = new VeryLinkWebSession({ carrier: cA, initiator: true, staticPriv: privA, psk, expectedPeerPubHex: bytesToHex(x25519PublicKey(privB)) });
  const sB = new VeryLinkWebSession({ carrier: cB, initiator: false, staticPriv: privB, psk, expectedPeerPubHex: bytesToHex(x25519PublicKey(privA)) });

  // Server echoes encrypted HTTP request back as status 200
  sB.onMessage(({ lane, msgType, payload }) => {
    if (lane !== 0x01 || msgType !== 0x78) return;
    const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
    const id = dv.getUint32(0, false);
    const hlen = dv.getUint16(4, false);
    const head = new TextDecoder().decode(payload.subarray(6, 6 + hlen));
    const respBody = new TextEncoder().encode(`OK:${head.trim()}`);
    const out = new Uint8Array(6 + respBody.length);
    const odv = new DataView(out.buffer);
    odv.setUint32(0, id, false);
    odv.setUint16(4, 200, false);
    out.set(respBody, 6);
    sB.send(0x01, 0x79, out);
  });

  const bridge = new VeryLinkFetchBridge(sA);
  await Promise.all([sA.connect(), sB.connect()]);
  const res = await bridge.request('GET', '/media/index.m3u8');
  assert.equal(res.status, 200);
  assert.equal(new TextDecoder().decode(res.body), 'OK:GET /media/index.m3u8');
  sA.close(); sB.close();
});
