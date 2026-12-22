"""Loopback regression: python3 tests/bench_smoke.py build/vlink_demo"""
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile


DEMO = str(Path(sys.argv[1]).resolve())


def run(name, flags, expected, *, tcp=True, timeout=False):
    with tempfile.TemporaryDirectory() as cwd:
        with socket.socket() as reserve:
            reserve.bind(('127.0.0.1', 0))
            port = str(reserve.getsockname()[1])
        args = [DEMO, 'serve', '--port', '0']
        if tcp:
            args += ['--tcp-port', port]
        server = subprocess.Popen(args, cwd=cwd, stdout=subprocess.PIPE, text=True)
        try:
            pair = next(line.split()[1] for line in server.stdout if line.startswith('PAIRTEXT '))
            cmd = [DEMO, 'join', '-', '--host', '127.0.0.1', '--tcp-port', port,
                   '--echo', '1', '--settle', '300', '--bench', '1500001', *flags]
            result = subprocess.run(cmd, cwd=cwd, input=pair+'\n', text=True, timeout=15,
                                    env=dict(os.environ, VLINK_DEBUG_TCP='1'),
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            output = result.stdout
            assert result.returncode == int(timeout), output
            assert all(token in output for token in expected), output
            assert ('BENCH 1500001 bytes' in output) != timeout, output
            if not timeout:
                assert 'ECHO 0 rtt=' in output and '(timeout)' not in output, output
            print(name, 'passed')
        finally:
            server.terminate()
            server.wait(timeout=3)
            server.stdout.close()


if __name__ == '__main__':
    run('TCP', ['--tcp'], ['OPEN'])
    run('UDP with standby', ['--auto'], ['CARRIER udp', 'standby attached'])
    run('automatic standby selected', ['--auto', '--attach-tcp', '--prefer-tcp'],
        ['CARRIER udp', 'ATTACH tcp (preferred)'])
    run('drop active TCP', ['--auto', '--attach-tcp', '--prefer-tcp', '--kill-carrier-after', '5'],
        ['standby attached', 'KILL carrier'])
    run('standby unavailable', ['--auto'], ['CARRIER udp', 'standby unavailable'], tcp=False)
    run('UDP unavailable', ['--auto', '--udp-port', '1', '--auto-timeout', '300'], ['CARRIER tcp'])
    run('deadline', ['--bench-timeout', '1'], ['deadline'], timeout=True)
