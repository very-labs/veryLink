// Real Hub row encoder and browser reducer, synthetic current views. No SSE server or UI.
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { queueLink } from './queue_link.mjs';

const [, , root, exe] = process.argv;
const hub = name => import(pathToFileURL(resolve(root, 'pi-package/lib/hub', name + '.js')));
const { createViewCache, encode } = await hub('view-stream');
const { applyViewFrame } = await hub('web/app');
const prepare = createViewCache();
const dir = mkdtempSync(join(tmpdir(), 'vl-view-'));
const { start, stop, cross } = queueLink(exe, dir);
const bytes = x => Buffer.byteLength(JSON.stringify(x));
const ids = Array.from({ length: 32 }, (_, i) => `i${i}`);
function sample(seq, progress, order = ids, epoch = 'hub-A') {
  const instances = order.map(instance_id => ({ instance_id, state: 'available',
    progress: instance_id === 'i0' ? progress : 0, summary: '测试'.repeat(32), observed_at: String(seq) }));
  const samples = { instances, discovery: { count: instances.length } };
  return { seq, samples, prepared: prepare({ view_epoch: epoch, coverage: {}, samples }, seq) };
}

// Acknowledged baseline and newest pending view are independent. Never store a chain of deltas.
let base, inflight, pending, client, generation = 1;
function offer(s) { pending = s; }
function next(force = false) {
  if (inflight || !pending) return null;
  const out = encode(pending.prepared, base?.baseline);
  const body = JSON.parse(out.data);
  // Hub's changed count omits ordering and coverage. Don't delay those changes.
  const shape = JSON.stringify([body.order, body.coverage]);
  if (!force && !out.changed && out.kind === 'change' && shape === base.shape) return null;
  const frame = { ...body, generation, kind: out.kind, base: out.kind === 'change' ? base.seq : null };
  inflight = { frame, shape, baseline: out.baseline, seq: frame.sequence, samples: pending.samples };
  pending = null;
  return frame;
}
function apply(f) {
  if (f.generation !== generation) return false;
  if (f.kind === 'change' && (!client || client.view_epoch !== f.view_epoch || client.sequence !== f.base)) return false;
  if (client?.view_epoch === f.view_epoch && f.sequence <= client.sequence) return false;
  client = applyViewFrame(f.kind === 'snapshot' ? null : client, f);
  return true;
}
async function deliver(frame) {
  assert.ok(apply(await cross('>', frame)));
  assert.deepEqual(client.instances, inflight.samples.instances);
  assert.deepEqual(client.discovery, inflight.samples.discovery);
  assert.equal(client.rows.size, client.instances.length);
}
async function ack() {
  const received = await cross('<', { epoch: client.view_epoch, applied: client.sequence });
  assert.equal(received.epoch, inflight.frame.view_epoch);
  assert.equal(received.applied, inflight.seq);
  base = { seq: inflight.seq, shape: inflight.shape, baseline: inflight.baseline };
  inflight = null;
}
async function reconnect() {
  await stop();
  generation++;
  start('reconnect');
  const resume = await cross('<', { epoch: client.view_epoch, applied: client.sequence });
  inflight = null;
  if (resume.epoch !== base?.baseline.epoch || resume.applied !== base.seq) base = null;
}

try {
  start('relay');
  offer(sample(1, 0));
  const snapshot = next();
  assert.equal(snapshot.kind, 'snapshot');
  await deliver(snapshot); await ack();
  offer(sample(2, 0));
  assert.equal(next(), null); // freshness alone can wait
  offer(sample(3, 1));
  const first = next();
  assert.equal(first.base, 1);
  assert.equal(first.upsert.length, 1);
  assert.ok(bytes(first) * 4 < bytes(snapshot));
  await deliver(first);
  for (let seq = 4; seq <= 103; ++seq) {
    offer(sample(seq, seq));
    assert.equal(next(), null);
  }
  await ack();
  const latest = next();
  assert.equal(latest.base, 3);
  assert.equal(latest.sequence, 103);
  assert.equal(latest.upsert.length, 1);
  assert.equal(apply({ ...latest, base: 2 }), false);
  await deliver(latest); await ack();
  assert.equal(apply(latest), false);
  await reconnect();
  assert.equal(apply(snapshot), false);
  offer(sample(104, 103, ids.toReversed()));
  const reordered = next();
  assert.equal(reordered.kind, 'change');
  assert.deepEqual(reordered.upsert, []);
  await deliver(reordered); await ack();
  const order = ids.slice(0, -1).reverse();
  offer(sample(105, 103, order));
  const removed = next();
  assert.deepEqual(removed.remove, ['i31']);
  assert.deepEqual(removed.upsert, []);
  await deliver(removed); await ack();
  offer(sample(106, 104, order));
  await deliver(next());
  await reconnect(); // last applied cursor never made it back
  offer(sample(107, 105));
  const reset = next();
  assert.equal(reset.kind, 'snapshot');
  await deliver(reset); await ack();
  offer(sample(108, 105));
  assert.equal(next(), null);
  await deliver(next(true)); await ack(); // bounded freshness flush
  offer(sample(1, 0, ['i7'], 'hub-B'));
  const restarted = next();
  assert.equal(restarted.kind, 'snapshot');
  await deliver(restarted); await ack();
  assert.equal(apply(first), false);
  console.log(`Hub view: 32 rows ${bytes(snapshot)} B, one-row change ${bytes(first)} B, 100 pending views -> 1, resync passed`);
} finally {
  try { await stop(); } finally { rmSync(dir, { recursive: true, force: true }); }
}
