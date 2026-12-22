import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const [, , root, exe, count = '4'] = process.argv;
const { validateUpdate } = await import(pathToFileURL(resolve(root, 'pi-package/lib/hub/session-adapter.js')));
const rounds = Number(count);
assert.ok(Number.isInteger(rounds) && rounds > 0 && rounds <= 100);
const at = new Date().toISOString();
const line = (id, text) => JSON.stringify(validateUpdate({ kind: 'assistant_delta', at, message_id: id, text })) + '\n';
const live = line('live', '实时🙂');
const history = Array.from({ length: 64 }, (_, i) => {
  const id = `history-${i}`;
  return line(id, 'x'.repeat(1025 - Buffer.byteLength(line(id, 'x'))));
}).join('');
assert.equal(Buffer.byteLength(history), 65536);
const runs = { shared: [], window: [], split: [] };
for (let i = 0; i < rounds; i++) {
  const command = i % 2 ? { op: 'respond', approval: 'a1', option: 'deny' } : { op: 'cancel', turn: 't1' };
  for (const mode of (i % 2 ? ['split', 'window', 'shared'] : ['shared', 'window', 'split'])) {
    const dir = mkdtempSync(join(tmpdir(), 'vl-latency-'));
    try {
      const child = spawnSync(exe, [join(dir, 'a'), join(dir, 'b'), mode], {
        input: JSON.stringify(command) + '\n' + live + history, timeout: 6000, encoding: 'utf8',
      });
      if (child.error) throw child.error;
      assert.equal(child.status, 0, child.stderr);
      runs[mode].push(JSON.parse(child.stdout));
    } finally { rmSync(dir, { recursive: true, force: true }); }
  }
}
for (const [mode, results] of Object.entries(runs)) {
  const stats = {};
  for (const key of Object.keys(results[0])) {
    const ordered = results.map(r => r[key]).sort((a, b) => a-b);
    stats[key] = [0.5, 0.95].map(p => ordered[Math.ceil(p * rounds)-1]);
  }
  console.log(`${mode} n=${rounds} [p50,p95]`, JSON.stringify(stats));
  // Gate on progress, not machine-dependent wall time.
  if (mode !== 'shared') {
    assert.equal(stats.beforeReply[0], 0);
  }
  assert.equal(stats.beforeLive[0], { shared: 65536, window: 8192, split: 0 }[mode]);
}
