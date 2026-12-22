// Real ACP v1 adapter and Hub log, with a test-only projection between them.
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { queueLink } from './queue_link.mjs';

const [, , root, exe] = process.argv;
const load = name => import(pathToFileURL(resolve(root, 'pi-package/lib', name + '.js')));
const { openAcpSession, ACP_PROTOCOL_VERSION } = await load('kernel/adapters/acp');
const { newSid, openReader, openWriter } = await load('hub/session-store');
const { validateApprovalResponse } = await load('hub/session-adapter');
assert.equal(ACP_PROTOCOL_VERSION, 1);
const home = mkdtempSync(join(tmpdir(), 'vl-acp-'));
const sid = newSid(), reader = openReader({ home });
const actor = { kind: 'human', credential_id: 'fixture', via: 'web' };
const { start, stop, cross } = queueLink(exe, home);
let writer, agent, turn, pending, cursor = null, observerError;
const replica = [];
const permission = Promise.withResolvers(), streaming = Promise.withResolvers();
const log = (kind, fields) => writer.append({ kind, at: new Date().toISOString(), ...fields });

function onEvent({ sessionId, update }) {
  if (sessionId !== agent?.sessionId || !turn) return;
  try {
    if (update.sessionUpdate === 'agent_message_chunk' && update.content.type === 'text') {
      const text = update.content.text;
      log('assistant_delta', { message_id: turn.id, text });
      turn.text += text;
      if (turn.id === 't2') streaming.resolve();
    } else if (update.sessionUpdate === 'tool_call') {
      log('tool_start', { tool_call_id: update.toolCallId, name: update.title, input_summary: '' });
    } else if (update.sessionUpdate === 'tool_call_update' && update.status === 'failed') {
      log('tool_end', { tool_call_id: update.toolCallId, status: 'error', output_summary: '' });
    }
  } catch (e) { observerError = e; } // adapter intentionally isolates observer exceptions
}
function permissionGate(req) {
  // This adapter chooses the first matching option. Accept only the fixture's exact pair.
  if (!turn || pending || req.sessionId !== agent.sessionId || req.toolCall.toolCallId !== 'demo-1' ||
      req.options.length !== 2 || req.options[0].kind !== 'allow_once' || req.options[1].kind !== 'reject_once')
    throw new Error('unsupported fixture request');
  const answer = Promise.withResolvers();
  pending = { id: 'approval-1', answer, turn: turn.id };
  log('approval_request', { approval_id: pending.id, tool_call_id: req.toolCall.toolCallId,
    title: req.toolCall.title, detail: '', options: ['deny'] });
  permission.resolve();
  return answer.promise;
}
function deny(input) {
  const command = validateApprovalResponse({ ...input, actor });
  if (!pending || pending.id !== command.approval_id || pending.turn !== turn.id || command.option !== 'deny') return false;
  log('approval_resolved', { approval_id: pending.id, outcome: 'selected', option: 'deny', actor });
  pending.answer.resolve({ outcome: 'deny' });
  pending = null;
  return true;
}
async function sync() {
  const req = await cross('<', { sid, cursor });
  const page = reader.read(req.sid, { cursor: req.cursor });
  const result = await cross('>', page);
  assert.doesNotMatch(JSON.stringify(result), /not-for-client|local-agent|permission-1|rawInput/);
  for (const item of result.items) {
    assert.equal(item.seq, replica.length + 1);
    replica.push(item.update);
  }
  cursor = result.next_cursor;
  return result.items.map(item => item.update);
}
async function begin(id, text) {
  assert.ok(!turn);
  const input = await cross('<', { request_key: `q-${id}`, text });
  log('user_message', { ...input, actor, budget_ref: 'local:test' });
  log('turn_start', { turn_id: id, request_key: input.request_key });
  turn = { id, text: '', done: agent.prompt(input.text, { timeoutMs: 5000 }) };
  turn.done.catch(() => {}); // also awaited by finish or the next event barrier
}
async function barrier(signal) {
  await Promise.race([signal.promise, turn.done.then(() => assert.fail('prompt settled before expected update'))]);
}
async function finish() {
  const { stopReason } = await turn.done;
  if (observerError) throw observerError;
  assert.ok(!pending && ['end_turn', 'cancelled'].includes(stopReason));
  log('assistant_message', { message_id: turn.id, text: turn.text });
  log('turn_end', { turn_id: turn.id, stop_reason: stopReason === 'cancelled' ? 'cancelled' : 'completed' });
  turn = null;
  return sync();
}

try {
  writer = await openWriter({ home, sid, create: true });
  agent = await openAcpSession({ command: process.execPath, cwd: home, env: { HOME: home },
    args: [fileURLToPath(new URL('./queue_fixture/acp.mjs', import.meta.url))], onEvent, permissionGate, requestTimeoutMs: 5000 });
  start('relay');
  await begin('t1', '申请确认');
  await barrier(permission);
  const initial = await sync();
  assert.deepEqual(initial.map(u => u.kind), ['user_message', 'turn_start', 'assistant_delta', 'tool_start', 'approval_request']);
  await stop();
  start('reconnect');
  assert.deepEqual(await sync(), []);
  const decision = { request_key: 'r1', approval_id: initial.at(-1).approval_id, option: 'deny' };
  assert.ok(!deny(await cross('<', { ...decision, approval_id: 'expired' })));
  assert.ok(!deny(await cross('<', { ...decision, option: 'allow' })));
  assert.ok(deny(await cross('<', decision)));
  assert.ok(!deny(await cross('<', decision)));
  const tail = await finish();
  assert.deepEqual(tail.map(u => u.kind), ['approval_resolved', 'tool_end', 'assistant_delta', 'assistant_message', 'turn_end']);
  assert.equal(tail.at(-2).text, '开始🙂，已拒绝');
  await begin('t2', '中断本轮');
  await barrier(streaming);
  assert.equal((await sync()).at(-1).text, '处理中');
  const cancel = await cross('<', { turn_id: 't2' });
  assert.equal(cancel.turn_id, turn.id);
  agent.cancel();
  const stopped = await finish();
  assert.equal(stopped[0].text, '，停止中');
  assert.equal(stopped.at(-1).stop_reason, 'cancelled');
  await begin('t3', '继续');
  assert.equal((await finish()).at(-2).text, '新一轮');
  assert.deepEqual(replica.filter(u => u.kind === 'turn_end').map(u => u.stop_reason), ['completed', 'cancelled', 'completed']);
  assert.deepEqual(replica, reader.read(sid).items.map(item => item.update));
  console.log(`ACP v1: ${replica.length} Hub events, one agent, permission across reconnect, cancel settled, follow-up completed`);
} finally {
  try { await agent?.close(); } finally {
    try { await stop(); } finally {
      try { await writer?.close(); } finally { rmSync(home, { recursive: true, force: true }); }
    }
  }
}
