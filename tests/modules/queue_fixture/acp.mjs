// Deterministic stdio peer. No tools, files, network or model calls.
import assert from 'node:assert/strict';
import { createInterface } from 'node:readline';

const sessionId = 'local-agent';
const send = message => console.log(JSON.stringify({ jsonrpc: '2.0', ...message }));
const reply = (id, result) => send({ id, result });
const update = (update, id = sessionId) => send({ method: 'session/update', params: { sessionId: id, update } });
const chunk = text => ({ sessionUpdate: 'agent_message_chunk', content: { type: 'text', text } });
let active, count = 0;
for await (const line of createInterface({ input: process.stdin })) {
  const { jsonrpc, id, method, params, result } = JSON.parse(line);
  assert.equal(jsonrpc, '2.0');
  if (method === 'initialize') {
    assert.equal(params.protocolVersion, 1);
    reply(id, { protocolVersion: 1, agentCapabilities: {} });
  } else if (method === 'session/new') {
    reply(id, { sessionId });
  } else if (method === 'session/prompt') {
    assert.equal(params.sessionId, sessionId);
    assert.equal(active, undefined);
    active = id;
    const text = params.prompt[0].text;
    switch (++count) {
      case 1: {
        assert.equal(text, '申请确认');
        update(chunk('not-for-client'), 'another-session');
        update({ ...chunk('not-for-client'), sessionUpdate: 'agent_thought_chunk' });
        update(chunk('开始🙂'));
        const toolCall = { toolCallId: 'demo-1', title: '模拟操作', status: 'pending', rawInput: { note: 'not-for-client' } };
        update({ sessionUpdate: 'tool_call', ...toolCall });
        send({ id: 'permission-1', method: 'session/request_permission', params: { sessionId, toolCall,
          options: [{ kind: 'allow_once', optionId: 'yes-1', name: 'Allow' }, { kind: 'reject_once', optionId: 'no-1', name: 'Reject' }] } });
        break;
      }
      case 2:
        assert.equal(text, '中断本轮');
        update(chunk('处理中'));
        break;
      case 3:
        assert.equal(text, '继续');
        update(chunk('新一轮'));
        reply(active, { stopReason: 'end_turn' });
        active = undefined;
        break;
      default: assert.fail('unexpected prompt replay');
    }
  } else if (id === 'permission-1' && !method) {
    assert.deepEqual(result.outcome, { outcome: 'selected', optionId: 'no-1' });
    update({ sessionUpdate: 'tool_call_update', toolCallId: 'demo-1', status: 'failed' });
    update(chunk('，已拒绝'));
    reply(active, { stopReason: 'end_turn' });
    active = undefined;
  } else if (method === 'session/cancel') {
    assert.equal(params.sessionId, sessionId);
    assert.equal(id, undefined);
    assert.equal(count, 2);
    update(chunk('，停止中'));
    reply(active, { stopReason: 'cancelled' });
    active = undefined;
  } else assert.fail('unknown frame');
}
