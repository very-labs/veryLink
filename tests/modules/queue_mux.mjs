import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const exe = process.argv[3];
for (const mode of ['native', 'credit']) {
  const dir = mkdtempSync(join(tmpdir(), 'vl-mux-'));
  try {
    const child = spawnSync(exe, [join(dir, 'a'), join(dir, 'b'), mode], { timeout: 15000, encoding: 'utf8' });
    if (child.error) throw child.error;
    assert.equal(child.status, 0, child.stderr);
    console.log(mode, child.stdout.trim());
  } finally { rmSync(dir, { recursive: true, force: true }); }
}
