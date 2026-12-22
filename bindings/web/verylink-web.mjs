// @verylink/web: Zero-trust end-to-end encrypted browser & Node.js client over pluggable WebCarriers:
// - WebSocketCarrier (wss:// through any firewall/CDN/proxy, zero UDP/TURN required)
// - WebRtcDataChannelCarrier (browser P2P RTCDataChannel with SDP signaling via mesh_ctrl 0x93)
//
// Security invariants:
// - Remote static public key pinning (or non-zero PSK) is mandatory unless explicitly opted out.
// - Full 9-byte DATA wire header (`[0x04][nonce_be64]`) is authenticated in AEAD AAD.
// - Early frames/close events arriving before `onFrame`/`onClose` registration are safely buffered.

import {
  NoiseXXpsk3Handshake,
  bytesToHex,
  ctEq,
  hexToBytes,
  isNonZero,
  zeroize,
} from './verylink-crypto.mjs';

export const MAX_WEB_FRAME = 1 << 20; // 1 MiB anti-OOM cap
const MAX_EARLY_FRAMES = 8;
const MAX_RTC_BUFFERED = 4 << 20; // 4 MiB WebRTC backpressure ceiling

const FRAME_HS1 = 0x01;
const FRAME_HS2 = 0x02;
const FRAME_HS3 = 0x03;
const FRAME_DATA = 0x04;

function randomBytes32() {
  const b = new Uint8Array(32);
  globalThis.crypto.getRandomValues(b);
  return b;
}

function toBytesOrReject(data) {
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  return null;
}

/**
 * Pluggable WebSocket carrier (`wss://` or `ws://127.0.0.1` for local dev).
 * Buffers up to `MAX_EARLY_FRAMES` before `onFrame` is attached; enforces `MAX_WEB_FRAME`.
 */
export class WebSocketCarrier {
  constructor(ws) {
    this._ws = ws;
    this._ws.binaryType = 'arraybuffer';
    this._onFrame = null;
    this._onClose = null;
    this._earlyFrames = [];
    this._closed = false;

    this._ws.addEventListener('message', (ev) => {
      const bytes = toBytesOrReject(ev.data);
      if (!bytes || bytes.byteLength > MAX_WEB_FRAME) {
        this.close();
        return;
      }
      if (this._onFrame) {
        this._onFrame(bytes);
      } else if (this._earlyFrames.length < MAX_EARLY_FRAMES) {
        this._earlyFrames.push(bytes);
      } else {
        this.close();
      }
    });
    this._ws.addEventListener('error', () => { this.close(); });
    this._ws.addEventListener('close', () => {
      if (this._closed) return;
      this._closed = true;
      if (this._onClose) this._onClose();
    });
  }

  static connect(url, WebSocketCtor = globalThis.WebSocket, timeoutMs = 10_000) {
    return new Promise((resolve, reject) => {
      const ws = new WebSocketCtor(url);
      ws.binaryType = 'arraybuffer';
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        cleanup();
        ws.addEventListener('error', () => {}); // Prevent unhandled error in Node ws during CONNECTING close
        try { ws.close(); } catch { /* ignore */ }
        reject(new Error('WebSocket connect timeout'));
      }, timeoutMs);
      const onOpen = () => { if (settled) return; settled = true; cleanup(); resolve(new WebSocketCarrier(ws)); };
      const onErr = (e) => { if (settled) return; settled = true; cleanup(); reject(e instanceof Error ? e : new Error('WebSocket connect failed')); };
      const onClose = () => { if (settled) return; settled = true; cleanup(); reject(new Error('WebSocket closed before open')); };
      const cleanup = () => {
        clearTimeout(timer);
        ws.removeEventListener('open', onOpen);
        ws.removeEventListener('error', onErr);
        ws.removeEventListener('close', onClose);
      };
      ws.addEventListener('open', onOpen);
      ws.addEventListener('error', onErr);
      ws.addEventListener('close', onClose);
    });
  }

  onFrame(cb) {
    this._onFrame = cb;
    if (cb && this._earlyFrames.length > 0) {
      const queued = this._earlyFrames.splice(0);
      for (const f of queued) cb(f);
    }
  }

  onClose(cb) {
    this._onClose = cb;
    if (cb && this._closed) queueMicrotask(cb);
  }

  send(bytes) {
    if (this._closed) throw new Error('WebSocketCarrier is closed');
    if (bytes.byteLength > MAX_WEB_FRAME) throw new Error('frame exceeds MAX_WEB_FRAME');
    this._ws.send(bytes);
  }

  close() {
    if (this._closed) return;
    this._closed = true;
    try { this._ws.close(); } catch { /* ignore */ }
    if (this._onClose) this._onClose();
  }
}

/**
 * Browser-native WebRTC P2P carrier (`RTCDataChannel`) replacing external TURN/signaling stacks.
 * Enforces `sctp.maxMessageSize` and `bufferedAmount` backpressure ceiling.
 */
export class WebRtcDataChannelCarrier {
  constructor(dataChannel, peerConnection = null) {
    this._dc = dataChannel;
    this._pc = peerConnection;
    this._dc.binaryType = 'arraybuffer';
    this._onFrame = null;
    this._onClose = null;
    this._earlyFrames = [];
    this._closed = false;

    const handleMsg = (ev) => {
      const bytes = toBytesOrReject(ev.data);
      if (!bytes || bytes.byteLength > MAX_WEB_FRAME) {
        this.close();
        return;
      }
      if (this._onFrame) {
        this._onFrame(bytes);
      } else if (this._earlyFrames.length < MAX_EARLY_FRAMES) {
        this._earlyFrames.push(bytes);
      } else {
        this.close();
      }
    };
    const handleClose = () => {
      if (this._closed) return;
      this._closed = true;
      if (this._onClose) this._onClose();
    };
    if (typeof this._dc.addEventListener === 'function') {
      this._dc.addEventListener('message', handleMsg);
      this._dc.addEventListener('error', handleClose);
      this._dc.addEventListener('close', handleClose);
    } else {
      this._dc.onmessage = handleMsg;
      this._dc.onerror = handleClose;
      this._dc.onclose = handleClose;
    }
  }

  onFrame(cb) {
    this._onFrame = cb;
    if (cb && this._earlyFrames.length > 0) {
      const queued = this._earlyFrames.splice(0);
      for (const f of queued) cb(f);
    }
  }

  onClose(cb) {
    this._onClose = cb;
    if (cb && this._closed) queueMicrotask(cb);
  }

  send(bytes) {
    if (this._closed || (this._dc.readyState && this._dc.readyState !== 'open')) {
      throw new Error('RTCDataChannel not open');
    }
    const maxSctp = this._pc?.sctp?.maxMessageSize || 65536;
    if (bytes.byteLength > Math.min(MAX_WEB_FRAME, maxSctp)) {
      throw new Error(`frame ${bytes.byteLength} exceeds RTCDataChannel maxMessageSize ${maxSctp}`);
    }
    if ((this._dc.bufferedAmount || 0) > MAX_RTC_BUFFERED) {
      throw new Error('RTCDataChannel backpressure limit exceeded');
    }
    this._dc.send(bytes);
  }

  close() {
    if (this._closed) return;
    this._closed = true;
    try { this._dc.close(); } catch { /* ignore */ }
    try { if (this._pc) this._pc.close(); } catch { /* ignore */ }
    if (this._onClose) this._onClose();
  }
}

/**
 * End-to-end Noise_XXpsk3 encrypted session over any `WebCarrier`.
 * Requires `expectedPeerPubHex` OR non-zero 32-byte `psk` unless `allowUnauthenticatedPeer: true`.
 */
export class VeryLinkWebSession {
  constructor({
    carrier,
    initiator,
    staticPriv,
    psk = null,
    expectedPeerPubHex = null,
    prologue = new Uint8Array(0),
    handshakeTimeoutMs = 10_000,
    allowUnauthenticatedPeer = false,
    cCoreKeyOrder = true,
  }) {
    if (!carrier || !(staticPriv instanceof Uint8Array) || staticPriv.length !== 32) {
      throw new Error('invalid VeryLinkWebSession arguments');
    }
    if (psk != null && (!(psk instanceof Uint8Array) || psk.length !== 32)) {
      throw new Error('psk must be a 32-byte Uint8Array');
    }
    const effPsk = psk ?? new Uint8Array(32);
    this._expectedPeer = expectedPeerPubHex ? hexToBytes(expectedPeerPubHex) : null;
    if (this._expectedPeer && this._expectedPeer.length !== 32) {
      throw new Error('expectedPeerPubHex must be 64 hex chars');
    }
    if (!allowUnauthenticatedPeer && !this._expectedPeer && !isNonZero(effPsk)) {
      throw new Error('must supply expectedPeerPubHex or non-zero psk (prevent silent MITM)');
    }

    this._carrier = carrier;
    this._initiator = Boolean(initiator);
    const eph = randomBytes32();
    this._hs = new NoiseXXpsk3Handshake({
      initiator: this._initiator,
      prologue,
      staticPriv,
      ephemeralPriv: eph,
      psk: effPsk,
      cCoreKeyOrder,
    });
    zeroize(eph);

    this._cipher = null;
    this._closed = false;
    this._connectCalled = false;
    this._failErr = null;
    this._timeoutMs = handshakeTimeoutMs;
    this._msgListeners = new Set();
    this._closeListeners = new Set();
    this._resolveReady = null;
    this._rejectReady = null;
    this._timer = null;

    this._readyPromise = new Promise((res, rej) => {
      this._resolveReady = res;
      this._rejectReady = rej;
    });
    // Prevent Node.js UnhandledPromiseRejection if close()/error occurs before connect() is awaited
    this._readyPromise.catch(() => {});

    this._carrier.onFrame((f) => this._handleFrame(f));
    this._carrier.onClose(() => this._failOrClose(new Error('carrier closed')));
  }

  get localPublicKeyHex() { return bytesToHex(this._hs.staticPub); }
  get remotePublicKeyHex() {
    return this._hs.remoteStaticPub ? bytesToHex(this._hs.remoteStaticPub) : null;
  }

  onMessage(cb) {
    if (typeof cb === 'function') this._msgListeners.add(cb);
    return () => this._msgListeners.delete(cb);
  }
  onClose(cb) {
    if (typeof cb === 'function') this._closeListeners.add(cb);
    return () => this._closeListeners.delete(cb);
  }

  connect() {
    if (this._cipher) return this._readyPromise; // Already completed (e.g. responder finished early)
    if (this._closed) return Promise.reject(this._failErr ?? new Error('session closed'));
    if (this._connectCalled) return this._readyPromise; // Idempotent
    this._connectCalled = true;

    this._timer = setTimeout(() => {
      this._failOrClose(new Error('Noise handshake timeout'));
    }, this._timeoutMs);

    if (this._initiator) {
      try {
        const m1 = this._hs.writeMsg1();
        const wire = new Uint8Array(1 + m1.length);
        wire[0] = FRAME_HS1;
        wire.set(m1, 1);
        this._carrier.send(wire);
      } catch (err) {
        this._failOrClose(err instanceof Error ? err : new Error('send msg1 failed'));
      }
    }
    return this._readyPromise;
  }

  /** Send encrypted application frame on Lane C (0x01) or Lane R (0x02). */
  send(lane, msgType, payload) {
    if (!this._cipher || this._closed) throw new Error('session not ready');
    if (!(payload instanceof Uint8Array) || payload.byteLength > MAX_WEB_FRAME - 64) {
      throw new Error('invalid payload');
    }
    const inner = new Uint8Array(2 + payload.byteLength);
    inner[0] = lane & 0xff;
    inner[1] = msgType & 0xff;
    inner.set(payload, 2);

    // Explicitly authenticate full 9-byte DATA wire header ([FRAME_DATA][nonce_be64]) in AEAD AAD
    const hdr = new Uint8Array(9);
    hdr[0] = FRAME_DATA;
    new DataView(hdr.buffer).setBigUint64(1, this._cipher._sn, false);
    const { nonce, ciphertext } = this._cipher.encrypt(hdr, inner);
    zeroize(inner);

    const wire = new Uint8Array(9 + ciphertext.length);
    wire[0] = FRAME_DATA;
    new DataView(wire.buffer).setBigUint64(1, nonce, false);
    wire.set(ciphertext, 9);
    this._carrier.send(wire);
  }

  close() {
    if (this._closed) return;
    this._closed = true;
    if (this._timer) { clearTimeout(this._timer); this._timer = null; }
    if (!this._cipher && this._rejectReady) {
      const rej = this._rejectReady;
      this._rejectReady = null;
      this._resolveReady = null;
      const err = this._failErr ?? new Error('session closed');
      this._failErr = err;
      rej(err);
    }
    if (this._hs) { this._hs.wipe(); }
    if (this._cipher) { this._cipher.close(); this._cipher = null; }
    this._carrier.close();
    for (const cb of [...this._closeListeners]) cb();
  }

  _failOrClose(err) {
    if (!this._failErr) this._failErr = err;
    this.close();
  }

  _verifyPeerPin() {
    if (!this._expectedPeer) return true;
    return this._hs.remoteStaticPub !== null && ctEq(this._hs.remoteStaticPub, this._expectedPeer);
  }

  _completeHandshake(cipher) {
    if (!this._verifyPeerPin()) {
      cipher.close();
      this._failOrClose(new Error('remote static public key mismatch (pinned peer rejected)'));
      return false;
    }
    this._cipher = cipher;
    if (this._timer) { clearTimeout(this._timer); this._timer = null; }
    const res = this._resolveReady;
    this._resolveReady = null;
    this._rejectReady = null;
    if (res) res(this);
    return true;
  }

  _handleFrame(frame) {
    if (this._closed || frame.byteLength < 2 || frame.byteLength > MAX_WEB_FRAME) return;
    const kind = frame[0];
    const body = frame.subarray(1);

    if (!this._cipher) {
      if (!this._initiator && kind === FRAME_HS1 && this._hs.step === 0) {
        if (!this._hs.readMsg1(body)) return this._failOrClose(new Error('invalid Noise msg1'));
        const m2 = this._hs.writeMsg2();
        if (!m2) return this._failOrClose(new Error('writeMsg2 failed'));
        const wire = new Uint8Array(1 + m2.length);
        wire[0] = FRAME_HS2; wire.set(m2, 1);
        try { this._carrier.send(wire); } catch (e) { this._failOrClose(e instanceof Error ? e : new Error('send msg2 failed')); }
      } else if (this._initiator && kind === FRAME_HS2 && this._hs.step === 1) {
        if (!this._hs.readMsg2(body)) return this._failOrClose(new Error('invalid Noise msg2'));
        if (!this._verifyPeerPin()) return this._failOrClose(new Error('remote static public key mismatch'));
        const res = this._hs.writeMsg3AndSplit();
        if (!res) return this._failOrClose(new Error('writeMsg3 failed'));
        const wire = new Uint8Array(1 + res.message.length);
        wire[0] = FRAME_HS3; wire.set(res.message, 1);
        try {
          this._carrier.send(wire);
        } catch (e) {
          res.cipher.close();
          return this._failOrClose(e instanceof Error ? e : new Error('send msg3 failed'));
        }
        this._completeHandshake(res.cipher);
      } else if (!this._initiator && kind === FRAME_HS3 && this._hs.step === 2) {
        const res = this._hs.readMsg3AndSplit(body);
        if (!res) return this._failOrClose(new Error('invalid Noise msg3'));
        this._completeHandshake(res.cipher);
      } else {
        this._failOrClose(new Error(`unexpected handshake frame 0x${kind.toString(16)}`));
      }
      return;
    }

    if (kind !== FRAME_DATA || body.byteLength < 8 + 16 + 2) return;
    const hdr = frame.subarray(0, 9);
    const nonce = new DataView(body.buffer, body.byteOffset, body.byteLength).getBigUint64(0, false);
    const ct = body.subarray(8);
    const pt = this._cipher.decrypt(nonce, hdr, ct);
    if (!pt || pt.byteLength < 2) return;
    const msg = { lane: pt[0], msgType: pt[1], payload: pt.subarray(2) };
    for (const cb of [...this._msgListeners]) cb(msg);
  }
}
