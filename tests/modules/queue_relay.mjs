// Only synthetic info records in temporary directories. No Hub, dispatcher or task execution.
import assert from 'node:assert/strict';
import { queueLink } from './queue_link.mjs';
import { mkdtempSync, mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const [, , root, exe] = process.argv;
if (process.platform === 'darwin') {
  process.env.HX_NATIVE_STATE_MODULE = join(dirname(fileURLToPath(import.meta.url)), 'queue_fixture');
}
const load = name => import(pathToFileURL(resolve(root, 'pi-package/lib', name + '.js')));
const Relay = await load('hub/a2a-relay');
const Protocol = await load('kernel/foundation/protocol');
const Outbox = await load('kernel/messages/outbox');
const Envelope = await load('kernel/messages/envelope');
const Inbound = await load('kernel/messages/inbound');
const dir = mkdtempSync(join(tmpdir(), 'vl-relay-'));
process.env.VLINK_QUEUE_LOCK_ROOT = dir;
const { start, stop, cross } = queueLink(exe, dir);

try {
  const [sender, receiver] = ['sender', 'receiver'].map(name => {
    const home = join(dir, name);
    mkdirSync(home);
    Protocol.stamp(home);
    const instance_id = Protocol.readInstanceId(home);
    assert.ok(instance_id);
    return { home, instance_id, generation: 1 };
  });
  const msg = { to: receiver.instance_id, kind: 'info', key: 'test-1', body: '只读回环🙂\n' + '内容'.repeat(700) };
  const { id } = await Outbox.send(sender.home, msg);
  const status = () => Outbox.status(sender.home, id);
  const inbox = new Map(); // Receiver port fixture, not the production intake.
  let now = Date.UTC(2026, 0, 1), state, lost = false, submits = 0;
  const storage = {
    read: (_, initial) => structuredClone(state ?? initial),
    update: async (_, initial, apply) => { state ??= structuredClone(initial); apply(state); },
  };
  const transport = { async call(reg, method, args) {
    if (reg === sender) {
      if (method === 'messagesPending') return Outbox.pending(sender.home, args);
      assert.equal(method, 'messagesNote');
      return Outbox.note(sender.home, args.id, args.stage, args.facts);
    }
    assert.equal(reg, receiver);
    const req = await cross('>', { method, args });
    const a = req.args;
    if (req.method === 'messagesPending') return cross('<', Outbox.pending(receiver.home, a));
    if (req.method === 'messagesRequest') {
      assert.equal(a.principal, Envelope.principalOf(sender.instance_id));
      assert.ok(inbox.has(a.inbox_id));
      return cross('<', { status: 'pending', observed_at: new Date(now).toISOString() });
    }
    assert.equal(req.method, 'submit');
    assert.equal(a.session_id, Envelope.principalOf(sender.instance_id));
    const head = Envelope.parse(a.why, Inbound.channelOf(a.session_id));
    assert.equal(head.from, sender.instance_id);
    assert.equal(head.message, a.request_key);
    assert.equal(head.kind, 'info');
    if (a.request_key !== id) {
      const refusal = await cross('<', { code: 'INTAKE-REFUSED' });
      throw Object.assign(new Error('fixture refusal'), refusal);
    }
    assert.equal(a.text, msg.body);
    submits++;
    const key = Inbound.inboxIdOf(head.from, head.message);
    const duplicate = inbox.has(key);
    if (duplicate) assert.deepEqual(inbox.get(key), a);
    else inbox.set(key, a);
    if (!lost) {
      lost = true;
      await stop(); // Accepted but no reply reached the sender.
      throw Object.assign(new Error('fixture disconnect'), { code: 'VLINK-CLOSED' });
    }
    return cross('<', { id: key, duplicate });
  }};
  const open = () => Relay.open({ registry: { list: () => [sender, receiver] }, storage, transport, now: () => now });
  const options = { instance: sender.instance_id };
  start('relay');
  let relay = open();
  const first = await relay.round(options);
  assert.equal(first.errors[0]?.code, 'VLINK-CLOSED');
  assert.equal(first.delivered, 0);
  assert.equal(status().state, 'pending-delivery');
  assert.equal(inbox.size, 1);
  start('reconnect');
  relay = open();
  now += 4999;
  assert.equal((await relay.round(options)).deferred, 1);
  assert.equal(submits, 1);
  now++;
  const retried = await relay.round(options);
  assert.equal(retried.delivered, 1);
  assert.equal(retried.duplicate, 1);
  assert.equal(submits, 2);
  assert.equal(inbox.size, 1);
  assert.equal(status().state, 'accepted');
  assert.equal(status().accepted.inbox_id, [...inbox.keys()][0]);
  assert.equal((await Outbox.send(sender.home, msg)).duplicate, true);
  await assert.rejects(Outbox.send(sender.home, { ...msg, body: '不同内容' }), { code: 'A2A-KEY-CONFLICT' });
  const refused = await Outbox.send(sender.home, { ...msg, key: 'test-2', body: '拒收测试' });
  const report = await relay.round(options);
  assert.equal(report.observed, 1);
  assert.equal(report.rejected, 1);
  assert.equal(status().state, 'accepted');
  assert.equal(status().observed.status, 'pending');
  assert.equal(Outbox.status(sender.home, refused.id).state, 'rejected');
  now += 60000;
  assert.deepEqual(Outbox.pending(sender.home).deliver, []);
  assert.equal((await relay.round(options)).rejected, 0);
  await stop();
  console.log('A2A: reply loss, paired reconnect, 5 s backoff, duplicate, conflict, observation and refusal passed');
} finally {
  try { await stop(); } finally { rmSync(dir, { recursive: true, force: true }); }
}
