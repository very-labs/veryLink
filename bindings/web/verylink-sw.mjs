// @verylink/web Service Worker E2E Zero-Trust Fetch Bridge (docs/34).
//
// Intercepts browser `fetch()` requests matching `pathPrefix` (e.g. "/vlink/"),
// validates method/path against CRLF injection & path traversal, encrypts HTTP envelopes
// end-to-end inside Noise_XXpsk3 (`VeryLinkWebSession`), and returns standard `Response`.

const MSG_HTTP_REQ = 0x78;
const MSG_HTTP_RES = 0x79;
const VALID_METHOD = /^[A-Z]{1,16}$/;
const MAX_ENVELOPE_BYTES = 1048576 - 64; // Matches VeryLinkWebSession MAX_WEB_FRAME - 64

async function readBoundedBody(request, maxBytes) {
  const cl = request.headers?.get?.('content-length');
  if (cl !== null && cl !== undefined) {
    const parsed = Number(cl);
    if (!Number.isFinite(parsed) || parsed < 0 || parsed > maxBytes) {
      const err = new Error('request body exceeds maximum envelope size');
      err.httpStatus = 413;
      throw err;
    }
  }
  if (request.body && typeof request.body.getReader === 'function') {
    const reader = request.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          const err = new Error('request body exceeds maximum envelope size');
          err.httpStatus = 413;
          throw err;
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    const out = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) { out.set(c, off); off += c.byteLength; }
    return out;
  }
  const buf = new Uint8Array(await request.arrayBuffer());
  if (buf.byteLength > maxBytes) {
    const err = new Error('request body exceeds maximum envelope size');
    err.httpStatus = 413;
    throw err;
  }
  return buf;
}

export class VeryLinkFetchBridge {
  constructor(session, { timeoutMs = 15_000, maxPending = 64 } = {}) {
    this._session = session;
    this._timeoutMs = timeoutMs;
    this._maxPending = maxPending;
    this._nextId = 1;
    this._pending = new Map();

    this._unsubMsg = this._session.onMessage(({ lane, msgType, payload }) => {
      if (lane !== 0x01 || msgType !== MSG_HTTP_RES || payload.byteLength < 6) return;
      const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
      const id = dv.getUint32(0, false);
      const status = dv.getUint16(4, false);
      const entry = this._pending.get(id);
      if (!entry) return;
      this._pending.delete(id);
      clearTimeout(entry.timer);
      entry.resolve({ status, body: payload.slice(6) });
    });

    this._unsubClose = this._session.onClose(() => {
      for (const [, entry] of this._pending) {
        clearTimeout(entry.timer);
        entry.reject(new Error('VeryLink session closed'));
      }
      this._pending.clear();
    });
  }

  dispose() {
    if (this._unsubMsg) { this._unsubMsg(); this._unsubMsg = null; }
    if (this._unsubClose) { this._unsubClose(); this._unsubClose = null; }
    for (const [, entry] of this._pending) {
      clearTimeout(entry.timer);
      entry.reject(new Error('VeryLinkFetchBridge disposed'));
    }
    this._pending.clear();
  }

  _allocId() {
    for (let i = 0; i <= this._maxPending + 1; i++) {
      this._nextId = (this._nextId + 1) >>> 0;
      if (this._nextId === 0) this._nextId = 1;
      if (!this._pending.has(this._nextId)) return this._nextId;
    }
    throw new Error('unable to allocate request id');
  }

  /** Send one E2E-encrypted request over `VeryLinkWebSession` (`0x78`) and await response (`0x79`). */
  async request(method, path, bodyBytes = new Uint8Array(0)) {
    if (this._pending.size >= this._maxPending) throw new Error('too many in-flight requests');
    if (typeof method !== 'string' || !VALID_METHOD.test(method)) throw new Error('invalid HTTP method');
    if (typeof path !== 'string' || !path.startsWith('/') || path.startsWith('//') || /[\x00-\x20\x7f\\]/.test(path)) {
      throw new Error('invalid HTTP path (control/whitespace/protocol-relative rejected)');
    }
    let decodedPath = path;
    try { decodedPath = decodeURIComponent(path.split('?')[0]); } catch {
      throw new Error('invalid percent-encoding in HTTP path');
    }
    if (decodedPath.startsWith('//') || /[\x00-\x1f\x7f\\]/.test(decodedPath) || /(^|\/)\.\.(\/|$)/.test(decodedPath)) {
      throw new Error('invalid HTTP path (traversal or decoded control char rejected)');
    }
    if (!(bodyBytes instanceof Uint8Array)) throw new Error('bodyBytes must be Uint8Array');
    const head = new TextEncoder().encode(`${method} ${path}\n`);
    if (head.byteLength > 16384) throw new Error('HTTP request head exceeds 16 KiB');
    if (6 + head.byteLength + bodyBytes.byteLength > MAX_ENVELOPE_BYTES) {
      const err = new Error('HTTP request exceeds maximum VeryLink frame size');
      err.httpStatus = 413;
      throw err;
    }
    const id = this._allocId();
    const frame = new Uint8Array(4 + 2 + head.byteLength + bodyBytes.byteLength);
    const dv = new DataView(frame.buffer);
    dv.setUint32(0, id, false);
    dv.setUint16(4, head.byteLength, false);
    frame.set(head, 6);
    frame.set(bodyBytes, 6 + head.byteLength);

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this._pending.delete(id);
        reject(new Error('VeryLink encrypted fetch timeout'));
      }, this._timeoutMs);
      this._pending.set(id, { resolve, reject, timer });
      try {
        this._session.send(0x01, MSG_HTTP_REQ, frame);
      } catch (e) {
        clearTimeout(timer);
        this._pending.delete(id);
        reject(e);
      }
    });
  }

  /** Helper for Service Worker `self.addEventListener('fetch', ...)` handler (same-origin only). */
  handleFetchEvent(event, pathPrefix = '/vlink/') {
    if (!pathPrefix || !pathPrefix.startsWith('/')) return false;
    const prefix = pathPrefix.endsWith('/') ? pathPrefix : `${pathPrefix}/`;
    const req = event.request;
    const url = new URL(req.url);
    if (typeof self !== 'undefined' && self.location && url.origin !== self.location.origin) return false;
    if (!url.pathname.startsWith(prefix)) return false;
    /* CSRF defense: block cross-site no-cors fetches, cross-site Sec-Fetch-Site, and cross-site form POSTs */
    if (req.mode === 'no-cors') return false;
    const fetchSite = req.headers?.get?.('sec-fetch-site');
    if (fetchSite) {
      const safeNav = (fetchSite === 'none' && req.mode === 'navigate' &&
                       (req.method === 'GET' || req.method === 'HEAD'));
      if (fetchSite !== 'same-origin' && !safeNav) return false;
    }
    if (req.mode === 'navigate' && req.method !== 'GET' && req.method !== 'HEAD') return false;
    const stripped = '/' + url.pathname.slice(prefix.length);
    let decoded = stripped;
    try { decoded = decodeURIComponent(stripped); } catch { return false; }
    if (stripped.startsWith('//') || decoded.startsWith('//') ||
        /[\x00-\x1f\x7f\\]/.test(decoded) || /(^|\/)\.\.(\/|$)/.test(decoded)) return false;
    const targetPath = stripped + url.search;
    event.respondWith((async () => {
      try {
        const body = req.method === 'GET' || req.method === 'HEAD'
          ? new Uint8Array(0)
          : await readBoundedBody(req, MAX_ENVELOPE_BYTES - 6 - 16384);
        const res = await this.request(req.method, targetPath, body);
        const status = (res.status >= 200 && res.status <= 599) ? res.status : 502;
        const nullBody = (status === 204 || status === 205 || status === 304);
        return new Response(nullBody ? null : res.body, {
          status,
          headers: { 'X-Content-Type-Options': 'nosniff' },
        });
      } catch (err) {
        const status = err?.httpStatus === 413 ? 413
          : (typeof err?.message === 'string' && err.message.includes('timeout')) ? 504 : 502;
        return new Response(null, { status, headers: { 'X-Content-Type-Options': 'nosniff' } });
      }
    })());
    return true;
  }
}
