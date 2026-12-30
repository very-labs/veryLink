import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { bytesToHex, x25519PublicKey } from '../bindings/web/verylink-crypto.mjs';
import { MAX_WEB_FRAME, VeryLinkWebSession } from '../bindings/web/verylink-web.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI = process.argv[2] && !process.argv[2].startsWith('-')
  ? process.argv[2]
  : path.resolve(HERE, '..', 'build', 'vlink_web_interop_cli');

function makeStdioCarrier(proc, tap = null) {
  let onFrame = null;
  let onClose = null;
  let buf = Buffer.alloc(0);
  let closed = false;

  proc.stdout.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 4) {
      const len = buf.readUInt32BE(0);
      if (buf.length < 4 + len) break;
      const frame = new Uint8Array(buf.subarray(4, 4 + len));
      buf = buf.subarray(4 + len);
      if (tap) tap('in', frame);
      if (onFrame) onFrame(frame);
    }
  });
  proc.on('close', () => {
    if (closed) return;
    closed = true;
    if (onClose) onClose();
  });

  return {
    onFrame(cb) { onFrame = cb; },
    onClose(cb) { onClose = cb; },
    send(bytes) {
      if (closed) throw new Error('carrier closed');
      if (tap) tap('out', bytes);
      const hdr = Buffer.alloc(4);
      hdr.writeUInt32BE(bytes.byteLength, 0);
      proc.stdin.write(hdr);
      proc.stdin.write(Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength));
    },
    sendRaw(bytes) {
      const hdr = Buffer.alloc(4);
      hdr.writeUInt32BE(bytes.byteLength, 0);
      proc.stdin.write(hdr);
      proc.stdin.write(Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength));
    },
    close() {
      if (closed) return;
      closed = true;
      try { proc.stdin.end(); } catch { /* ignore */ }
      if (onClose) onClose();
    },
  };
}

test('VeryLinkWebSession <-> C vlink_web_session E2E handshake, zero-plaintext, replay drop, and max payload', async () => {
  const proc = spawn(CLI, [], { stdio: ['pipe', 'pipe', 'inherit'] });
  const wireOut = [];
  const carrier = makeStdioCarrier(proc, (dir, frame) => {
    if (dir === 'out') wireOut.push(Buffer.from(frame));
  });

  const privA = new Uint8Array(32).fill(0x11);
  const privB = new Uint8Array(32).fill(0x33);
  const psk = new Uint8Array(32).fill(0x99);
  const pubBHex = bytesToHex(x25519PublicKey(privB));

  const sess = new VeryLinkWebSession({
    carrier,
    initiator: true,
    staticPriv: privA,
    psk,
    expectedPeerPubHex: pubBHex,
  });

  const received = [];
  sess.onMessage((m) => received.push(m));
  await sess.connect();
  assert.equal(sess.remotePublicKeyHex, pubBHex);

  const secret = 'WEB_TO_C_INTEROP_SECRET_MARKER';
  sess.send(0x01, 0x2a, new TextEncoder().encode(secret));
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(received.length, 1);
  assert.equal(received[0].lane, 0x01);
  assert.equal(received[0].msgType, 0x2a);
  assert.equal(new TextDecoder().decode(received[0].payload), secret);

  // Zero plaintext on wire
  const allWire = Buffer.concat(wireOut).toString('latin1');
  assert.equal(allWire.includes(secret), false);

  // Replay last DATA frame: C responder must silently drop it
  const lastDataFrame = wireOut[wireOut.length - 1];
  carrier.sendRaw(lastDataFrame);
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(received.length, 1);

  // Effective max payload (MAX_WEB_FRAME - 64 = 1,048,512 bytes) round-trips cleanly
  const maxPayload = new Uint8Array(MAX_WEB_FRAME - 64);
  for (let i = 0; i < maxPayload.length; i += 4096) maxPayload[i] = (i >> 12) & 0xff;
  sess.send(0x02, 0x7e, maxPayload);
  const deadline = Date.now() + 5000;
  while (received.length < 2 && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.equal(received.length, 2);
  assert.equal(received[1].payload.byteLength, MAX_WEB_FRAME - 64);
  assert.deepEqual(received[1].payload, maxPayload);

  // Max payload + 1 rejected locally
  assert.throws(() => sess.send(0x02, 0x7e, new Uint8Array(MAX_WEB_FRAME - 63)), /invalid payload/);

  let closedEvent = false;
  sess.onClose(() => { closedEvent = true; });
  sess.close();
  assert.equal(closedEvent, true);
  await new Promise((r) => proc.once('close', r));
});

test('VeryLinkWebSession rejects mismatched pinned peer pubkey against C responder', async () => {
  const proc = spawn(CLI, [], { stdio: ['pipe', 'pipe', 'inherit'] });
  const carrier = makeStdioCarrier(proc);
  const privA = new Uint8Array(32).fill(0x11);
  const psk = new Uint8Array(32).fill(0x99);

  const sess = new VeryLinkWebSession({
    carrier,
    initiator: true,
    staticPriv: privA,
    psk,
    expectedPeerPubHex: 'ff'.repeat(32),
  });

  await assert.rejects(() => sess.connect(), /mismatch/);
  await new Promise((r) => proc.once('close', r));
});
