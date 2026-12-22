import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const [, , root, exe] = process.argv;
const codec = await import(pathToFileURL(resolve(root, 'pi-package/lib/kernel/sites/codec.js')));
const common = { v: 1, site_id: 'vl-test', sent_at: '2026-01-01T00:00:00Z', boot_id: 'boot-1' };
const job = { ...common, execution_id: 'fixture', fencing: 3 };
const log = { ...job, type: 'log', seq: 0, stream: 'stdout', data: '中文🙂\u2028\u2029\n' };
const limit = codec.MAX_LINE_BYTES;
log.data += 'x'.repeat(limit + 1 - Buffer.byteLength(codec.encode(log)));
const records = [{ ...common, type: 'hello', protocols: [1], agent_version: 'fixture' },
  log, { ...job, type: 'done', result: { ok: true } }];
const encoded = records.map(value => Buffer.from(codec.encode(value, { direction: 'inbound' })));
assert.equal(encoded[1].length, limit + 1);
const input = Buffer.concat(encoded);
const dir = mkdtempSync(join(tmpdir(), 'vl-site-'));
try {
  const result = spawnSync(exe, [join(dir, 'a'), join(dir, 'b')], {
    input, maxBuffer: input.length + 65536, timeout: 30000,
  });
  if (result.error) throw result.error;
  assert.equal(result.status, 0, result.stderr.toString());
  assert.ok(input.equals(result.stdout), 'stream bytes changed');
  const decoder = codec.createDecoder();
  let index = 0;
  for (let offset = 0; offset < input.length; offset += 1031) {
    for (const item of decoder.push(result.stdout.subarray(offset, offset + 1031))) {
      assert.ok(item.ok);
      codec.validateEnvelope(item.value, { direction: 'inbound' });
      assert.ok(JSON.stringify(item.value) === JSON.stringify(records[index++]));
    }
  }
  assert.equal(index, records.length);
  assert.deepEqual(decoder.end(), []);
  assert.equal(codec.decodeAll(result.stdout.subarray(0, -1)).at(-1).ok, false);
  console.log(`Site codec: ${index} records, ${limit} byte maximum line, exact stream and truncated EOF verified`);
} finally {
  rmSync(dir, { recursive: true, force: true });
}
