"""Linux/macOS smoke: python3 tests/gateway_idle.py PAIR RELAY VLINK_HOME.

Measure both roles after registration and across lease renewal. No production
identities, administrative requests, or external traffic are needed.
"""
from contextlib import ExitStack
from pathlib import Path
import os
import select
import socket
import subprocess
import sys
import tempfile
import time


def expect(proc, prefix):
    if not select.select([proc.stdout], [], [], 6)[0] or not proc.stdout.readline().startswith(prefix):
        raise RuntimeError('missing gateway event: ' + prefix.decode())


def cpu(p):
    if p.poll() is not None:
        raise RuntimeError('peer exited during idle measurement')
    if sys.platform == 'darwin':
        elapsed = subprocess.check_output(['ps', '-p', str(p.pid), '-o', 'time='], text=True)
        minutes, seconds = elapsed.strip().split(':')
        return 60 * int(minutes) + float(seconds)
    fields = Path(f'/proc/{p.pid}/stat').read_text().rsplit(')', 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf('SC_CLK_TCK')


def stop(p):
    if p.poll() is None:
        p.terminate()
    try:
        p.wait(timeout=3)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()


def main(pair, gateway, publisher):
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        a, b = root / 'gateway', root / 'publisher'
        aid, bid = subprocess.check_output([pair, a, b], timeout=10, text=True).splitlines()
        with ExitStack() as ports:
            sockets = [ports.enter_context(socket.socket()) for _ in range(3)]
            for s in sockets:
                s.bind(('127.0.0.1', 0))
            port, entry, service = [str(s.getsockname()[1]) for s in sockets]
        server = subprocess.Popen([gateway, a, port, '--gateway', bid, entry, '3'],
                                  stdout=subprocess.PIPE, bufsize=0)
        stack.callback(stop, server)
        expect(server, b'READY')
        client = subprocess.Popen([publisher, 'register', b, aid, '127.0.0.1', port, service],
                                  stdout=subprocess.DEVNULL)
        stack.callback(stop, client)
        expect(server, b'ONLINE')
        time.sleep(0.5)
        peers = server, client
        start = time.monotonic()
        before = list(map(cpu, peers))
        time.sleep(5)  # longer than the lease, without opening any business streams
        elapsed = time.monotonic() - start
        usage = [(cpu(p) - old) * 100 / elapsed for p, old in zip(peers, before)]
        print('gateway %.2f%% publisher %.2f%% of one core' % tuple(usage))
        if select.select([server.stdout], [], [], 0)[0]:
            raise RuntimeError('unexpected state change during idle registration')
        if max(usage) > 10:
            raise SystemExit('idle CPU budget exceeded')


if __name__ == '__main__':
    main(*sys.argv[1:])
