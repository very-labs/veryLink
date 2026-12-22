// Darwin-only test port. Private single-run lock namespace, not a native-state implementation.
import { mkdirSync, rmdirSync } from 'node:fs';
import { basename, join } from 'node:path';

export function createMutex() {
  let held;
  return {
    tryAcquire(anchor) {
      const name = basename(anchor);
      if (!/^[a-f0-9]+\.lock$/.test(name) || held) throw Error('unexpected test lock');
      const path = join(process.env.VLINK_QUEUE_LOCK_ROOT, name);
      try { mkdirSync(path); }
      catch (e) { if (e.code === 'EEXIST') return false; throw e; }
      held = path;
      return true;
    },
    release() {
      if (held) rmdirSync(held);
      held = undefined;
    },
  };
}
