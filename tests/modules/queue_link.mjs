// Serialized test bridge; the two halves of the link live in site_stream.c.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { join } from 'node:path';
import { createInterface } from 'node:readline';

export function queueLink(exe, dir) {
  let child, lines, exited;
  function start(mode) {
    assert.ok(!child);
    child = spawn(exe, [join(dir, 'a'), join(dir, 'b'), mode], { stdio: ['pipe', 'pipe', 'inherit'] });
    exited = once(child, 'exit');
    lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  }
  async function stop() {
    if (!child) return;
    child.stdin.end();
    const [code] = await exited;
    child = null;
    assert.equal(code, 0);
  }
  async function cross(direction, value) {
    const data = JSON.stringify(value);
    assert.ok(Buffer.byteLength(data) < 16381);
    child.stdin.write(direction + data + '\n');
    const line = await lines.next();
    assert.equal(line.value, data);
    return JSON.parse(line.value);
  }
  return { start, stop, cross };
}
