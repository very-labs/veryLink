"""Exercise all SDK module subsets. Requires Ninja and an isolated build tree."""
import itertools
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
KEYS = ('forward', 'tasks', 'stun', 'punch', 'rendezvous_client')


def run(*args):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if result.returncode:
        raise SystemExit(result.stdout)


with tempfile.TemporaryDirectory(prefix='vlink-matrix-') as build:
    for enabled in itertools.product((False, True), repeat=len(KEYS)):
        selected = ';'.join(itertools.compress(KEYS, enabled))
        print('custom:', selected or '(base)', flush=True)
        run('cmake', '-S', ROOT, '-B', build, '-G', 'Ninja', '-DVLINK_PROFILE=custom',
            '-DCMAKE_BUILD_TYPE=Debug', '-DVLINK_MODULES=' + selected)
        run('cmake', '--build', build)
        run('ctest', '--test-dir', build, '--output-on-failure')
    print('Passed all', 2 ** len(KEYS), 'custom module combinations', flush=True)
