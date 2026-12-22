// Real Hub store and event validation. Both writer and local replica use disposable data.
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { queueLink } from './queue_link.mjs';

const [, , root, exe] = process.argv;
const hub = name => import(pathToFileURL(resolve(root, 'pi-package/lib/hub', name + '.js')));
const { newSid, openWriter, openReader, LIMITS } = await hub('session-store');
const { validateUpdate, LIMITS: fields } = await hub('session-adapter');
const home = mkdtempSync(join(tmpdir(), 'vl-events-'));
const sid = newSid(), file = join(home, 'replica.json');
const { start, stop, cross } = queueLink(exe, home);
const reader = openReader({ home });
const expected = [], cursors = [null];
let writer, replica = { sid, epoch: null, cursor: null, items: [] };
function append(update) {
  const event = { at: new Date().toISOString(), ...update };
  const { epoch, seq, cursor } = writer.append(event);
  expected.push({ epoch, seq, update: event });
  cursors.push(cursor);
}

// Atomic replacement is a small-test stand-in for an application transaction.
function commit(page) {
  const { items, epoch, next_cursor } = page;
  assert.equal(page.sid, sid);
  if (replica.epoch !== null) assert.equal(epoch, replica.epoch);
  assert.ok(items.length && items.length <= LIMITS.items);
  const [token, last, offset, ...extra] = next_cursor.split('.');
  assert.equal(token, epoch);
  assert.equal(last, String(items.at(-1).seq));
  assert.ok(!extra.length && /^[1-9]\d*$/.test(offset) && Number.isSafeInteger(Number(offset)));
  if (replica.cursor === next_cursor) {
    assert.deepEqual(items, replica.items.slice(-items.length));
    return false;
  }
  assert.equal(page.from, replica.cursor);
  assert.ok(Number(offset) > Number(replica.cursor?.split('.')[2] ?? 0));
  let seq = replica.items.length;
  for (const item of items) {
    assert.equal(item.epoch, epoch);
    assert.equal(item.seq, ++seq);
    validateUpdate(item.update);
  }
  const next = { sid, epoch, cursor: next_cursor, items: replica.items.concat(items) };
  writeFileSync(file + '.tmp', JSON.stringify(next), { flush: true });
  renameSync(file + '.tmp', file);
  replica = next;
  return true;
}
async function read(limit) {
  const req = await cross('<', { sid, cursor: replica.cursor, limit });
  assert.equal(req.sid, sid);
  return { sid, from: req.cursor, ...reader.read(sid, req) };
}
async function transfer(page, interrupt = false) {
  const data = Buffer.from(JSON.stringify(page));
  // Base64 is only for the small line-based test pipe. Never parse partial UTF-8.
  const chunks = [];
  for (let at = 0; at < data.length; at += 8191) {
    const part = await cross('>', { at, bytes: data.subarray(at, at + 8191).toString('base64') });
    assert.equal(part.at, at);
    chunks.push(Buffer.from(part.bytes, 'base64'));
    if (interrupt && at === 8191) return null;
  }
  assert.ok(!interrupt);
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}
async function reconnect() {
  await stop();
  replica = JSON.parse(readFileSync(file, 'utf8'));
  start('reconnect');
}
async function receive(limit) {
  const page = await transfer(await read(limit));
  assert.ok(commit(page));
  const ack = await cross('<', { sid, applied: replica.cursor });
  assert.equal(ack.applied, cursors[replica.items.length]);
  return page;
}

try {
  writer = await openWriter({ home, sid, create: true });
  start('relay');
  append({ kind: 'turn_start', turn_id: 't1', request_key: 'r1' });
  const prefix = '开始🙂\n';
  append({ kind: 'assistant_delta', message_id: 'm1', text: prefix });
  await receive(2);
  const delta = '中'.repeat(Math.floor(fields.delta / 3));
  const remaining = fields.message - Buffer.byteLength(prefix + delta);
  const text = prefix + delta + '🙂'.repeat(Math.floor(remaining / 4)) + '.'.repeat(remaining % 4);
  append({ kind: 'assistant_delta', message_id: 'm1', text: delta });
  append({ kind: 'assistant_message', message_id: 'm1', text });
  const partial = await read(2);
  assert.equal(await transfer(partial, true), null);
  await reconnect();
  assert.equal(replica.cursor, cursors[2]);
  assert.deepEqual(await receive(2), partial);
  append({ kind: 'tool_start', tool_call_id: 'c1', name: 'demo', input_summary: 'fixture' });
  append({ kind: 'approval_request', approval_id: 'p1', tool_call_id: 'c1', title: '模拟请求', detail: '', options: ['reject'] });
  const delivered = await transfer(await read(2));
  const gap = structuredClone(delivered);
  gap.items[0].seq++;
  assert.throws(() => commit(gap), { code: 'ERR_ASSERTION' });
  assert.throws(() => commit({ ...delivered, next_cursor: cursors[5] }), { code: 'ERR_ASSERTION' });
  assert.equal(replica.cursor, cursors[4]);
  assert.ok(commit(delivered)); // disconnect before the application ACK
  await writer.close();
  writer = await openWriter({ home, sid });
  append({ kind: 'approval_resolved', approval_id: 'p1', outcome: 'expired', actor: null, option: null });
  append({ kind: 'tool_end', tool_call_id: 'c1', status: 'cancelled', output_summary: '' });
  append({ kind: 'turn_end', turn_id: 't1', stop_reason: 'cancelled' });
  await reconnect();
  assert.equal(replica.cursor, cursors[6]);
  assert.equal(commit(await transfer(delivered)), false);
  const conflict = structuredClone(delivered);
  conflict.items[1].update.title = '冲突内容';
  assert.throws(() => commit(conflict), { code: 'ERR_ASSERTION' });
  assert.equal((await receive(3)).items[0].seq, 7);
  assert.deepEqual(replica.items, expected);
  const tail = await read(3);
  assert.deepEqual(tail.items, []);
  assert.equal(tail.next_cursor, replica.cursor);
  const [epoch, seq, offset] = replica.cursor.split('.');
  assert.throws(() => reader.read(sid, { cursor: `${epoch}.${seq}.${Number(offset) - 1}` }), { code: 'HUB-SESSION-CURSOR' });
  const other = await openWriter({ home, sid: newSid(), create: true });
  try {
    assert.throws(() => reader.read(other.sid, { cursor: replica.cursor }), { code: 'HUB-SESSION-RESET-REQUIRED' });
  } finally { await other.close(); }
  console.log(`Hub events: ${expected.length} ordered records, ${Buffer.byteLength(text)} B message, resume after #2 and #6, gap and stale cursor rejected`);
} finally {
  try { await stop(); } finally {
    try { await writer?.close(); } finally { rmSync(home, { recursive: true, force: true }); }
  }
}
