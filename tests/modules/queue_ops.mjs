// A single local command owner, real Hub runner + its own fake Pi. No live project or model.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { queueLink } from './queue_link.mjs';

const [, , root, exe] = process.argv;
const hub = name => import(pathToFileURL(resolve(root, 'pi-package/lib/hub', name + '.js')));
const Runner = await hub('session-runner');
const Store = await hub('session-store');
const Adapter = await hub('session-adapter');
const fake = resolve(root, 'tests/lib/fake-pi-session.mjs');
const dir = realpathSync(mkdtempSync(join(tmpdir(), 'vl-ops-')));
const home = join(dir, 'hub'), sid = Store.newSid();
const actor = { kind: 'human', credential_id: 'fixture', via: 'web' };
const budget_ref = 'fixture:local';
const { start, stop, cross } = queueLink(exe, dir);
const reader = Store.openReader({ home });
let runner, epoch;
async function launch(mode) {
  const binding = Adapter.bindingOf({ instance_id: 'vl-test', root: join(dir, 'project/.hx'), runtime: { root: join(dir, 'runtime') } });
  runner = await Runner.start({ home, sid, mode, binding, actor, budget_ref, pi: { argv: [process.execPath, fake] } },
    { env: { HOME: dir, TMPDIR: dir, HX_FAKE_PI_SESSION_DELAY_MS: '50' } });
  assert.equal(reader.state(sid).state, 'idle');
  epoch ??= runner.epoch;
  assert.equal(runner.epoch, epoch);
}
function events(kind) {
  const { items } = reader.read(sid, { limit: 500 });
  assert.ok(items.length < 500); // bounded fixture only
  return items.map(i => i.update).filter(u => u.kind === kind);
}
async function until(check) {
  const end = performance.now() + 5000;
  for (;;) {
    const result = check();
    if (result) return result;
    assert.ok(performance.now() < end, 'waiting for Hub update');
    await delay(5);
  }
}

// Only the test owner calls the runner. Never put its local IPC state on the wire.
function save(path, value) {
  writeFileSync(path + '.tmp', JSON.stringify(value), { flush: true, mode: 0o600 });
  renameSync(path + '.tmp', path);
}
const dispatched = { prompt: 0, respond: 0, cancel: 0 };
async function handle({ session, generation, op, key, text, approval, option, turn }, interrupt) {
  if (session !== sid || generation !== epoch) return { error: 'STALE_SESSION' };
  assert.ok(['prompt', 'respond', 'cancel'].includes(op));
  assert.match(key, /^[a-z0-9-]{1,64}$/);
  const digest = createHash('sha256').update(JSON.stringify([op, text, approval, option, turn])).digest('hex');
  const slot = createHash('sha256').update(JSON.stringify([sid, epoch, actor.credential_id, key])).digest('hex');
  const path = join(dir, slot + '.json');
  let prior;
  try { prior = JSON.parse(readFileSync(path, 'utf8')); }
  catch (error) { if (error.code !== 'ENOENT') throw error; }
  if (prior) {
    if (prior.digest !== digest) return { error: 'KEY_CONFLICT' };
    return prior.result ? { ...prior.result, replay: true } : { error: 'UNKNOWN' };
  }
  let args;
  if (op === 'prompt') args = Adapter.validatePrompt({ request_key: key, text, actor, budget_ref });
  if (op === 'respond') {
    const request = events('approval_request').find(u => u.approval_id === approval);
    if (!request || !request.options.includes(option) || events('approval_resolved').some(u => u.approval_id === approval))
      return { error: 'STALE_APPROVAL' };
    args = Adapter.validateApprovalResponse({ request_key: key, approval_id: approval, option, actor });
  }
  if (op === 'cancel') {
    if (!turn || events('turn_start').at(-1)?.turn_id !== turn || events('turn_end').some(u => u.turn_id === turn))
      return { error: 'STALE_TURN' };
    args = { request_key: key };
  }
  save(path, { digest });
  dispatched[op]++;
  const result = await Runner.call(reader.state(sid), op, args);
  if (interrupt) return; // fault injection: effect recorded, result not committed
  save(path, { digest, result });
  return result;
}
async function request(command, fault = '') {
  const packet = await cross('>', { session: sid, generation: epoch, ...command });
  const result = await handle(packet, fault === 'before-save');
  if (fault) {
    await stop();
    start('reconnect');
    return;
  }
  const reply = await cross('<', { key: packet.key, result });
  assert.equal(reply.key, command.key);
  return reply.result;
}

try {
  for (const part of ['project/.hx', 'runtime', 'hub']) mkdirSync(join(dir, part), { recursive: true });
  writeFileSync(join(dir, 'runtime/index.js'), 'export default function () {}\n');
  await launch('new');
  start('relay');
  const prompt = { op: 'prompt', key: 'q1', text: '[approve] 模拟交互' };
  await request(prompt, 'before-reply');
  const accepted = await request(prompt);
  assert.ok(accepted.replay && accepted.turn_id);
  assert.equal((await request({ ...prompt, text: 'changed' })).error, 'KEY_CONFLICT');
  assert.equal((await request({ ...prompt, generation: 'old' })).error, 'STALE_SESSION');
  const pending = await until(() => events('approval_request')[0]);
  const approval = (await cross('<', pending)).approval_id;
  const deny = { op: 'respond', key: 'a1', approval, option: 'deny' };
  await request(deny, 'before-reply');
  assert.equal((await request(deny)).replay, true);
  assert.equal((await request({ ...deny, option: 'allow' })).error, 'KEY_CONFLICT');
  assert.equal((await request({ ...deny, key: 'a2' })).error, 'STALE_APPROVAL');
  await until(() => reader.state(sid).state === 'idle' && events('turn_end').length === 1);
  assert.deepEqual(events('approval_resolved').map(u => u.option), ['deny']);
  await runner.close();
  await launch('resume');
  assert.equal((await request(deny)).replay, true);
  // Check what the real runner can recover independently of our receipt files.
  const known = await Runner.call(reader.state(sid), 'prompt', { request_key: prompt.key, text: prompt.text, actor, budget_ref });
  assert.ok(known.duplicate);
  assert.equal(known.turn_id, accepted.turn_id);
  assert.equal(known.seq, accepted.seq);
  assert.equal(events('user_message').length, 1);
  const slow = await request({ op: 'prompt', key: 'q2', text: '[slow] second' });
  const cancel = { op: 'cancel', key: 'c2', turn: slow.turn_id };
  await request(cancel, 'before-reply');
  await until(() => reader.state(sid).state === 'idle');
  const next = await request({ op: 'prompt', key: 'q3', text: '[slow] third' });
  assert.notEqual(next.turn_id, slow.turn_id);
  const receipt = await request(cancel);
  assert.ok(receipt.replay && receipt.cancelled && receipt.turn_id === slow.turn_id);
  assert.equal((await request({ ...cancel, key: 'late' })).error, 'STALE_TURN');
  assert.equal(events('turn_end').length, 2);
  assert.equal(dispatched.cancel, 1);
  const last = { op: 'cancel', key: 'c3', turn: next.turn_id };
  await request(last, 'before-save');
  assert.equal((await request(last)).error, 'UNKNOWN');
  const fact = events('turn_end').find(e => e.turn_id === next.turn_id);
  assert.equal((await cross('<', fact)).stop_reason, 'cancelled');
  assert.deepEqual(events('turn_end').map(e => [e.turn_id, e.stop_reason]), [
    [accepted.turn_id, 'completed'], [slow.turn_id, 'cancelled'], [next.turn_id, 'cancelled'],
  ]);
  assert.deepEqual(dispatched, { prompt: 3, respond: 1, cancel: 2 });
  assert.equal(events('user_message').length, 3);
  console.log('Hub ops: real runner, fake Pi; 3 lost replies, prompt resume, deny once, delayed cancel fenced, ambiguous result reconciled');
} finally {
  try { await stop(); } finally {
    try { await runner?.close(); } finally { rmSync(dir, { recursive: true, force: true }); }
  }
}
