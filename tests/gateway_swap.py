"""Live loopback blue/green: old stream, failed candidate, fresh dials and lease renewal."""
from contextlib import ExitStack
import os
from pathlib import Path
import signal
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
from gateway_idle import stop

SCRIPT = Path(__file__).resolve().parents[1] / 'tools/gateway/vlink-hot-swap.sh'


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(65536):
            self.request.sendall(data)


def exchange(sock):
    block = os.urandom(1024)
    sock.sendall(block)
    reply = bytearray()
    while len(reply) < len(block):
        part = sock.recv(len(block) - len(reply))
        if not part:
            raise RuntimeError('unexpected EOF on live stream')
        reply.extend(part)
    if reply != block:
        raise RuntimeError('echo mismatch')


def wait_for(condition, timeout=8):
    until = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > until:
            raise RuntimeError('timed out waiting for ' + condition.__name__)
        time.sleep(.05)


def main(pair, relay, publisher):
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp)
        a, b = root / 'a', root / 'b'
        aid, bid = subprocess.check_output([pair, a, b], text=True).splitlines()
        server = stack.enter_context(socketserver.ThreadingTCPServer(('127.0.0.1', 0), Echo))
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        stack.callback(server.shutdown)
        with socket.socket() as s, socket.socket() as t:
            s.bind(('127.0.0.1', 0)); t.bind(('127.0.0.1', 0))
            carrier, entry = str(s.getsockname()[1]), t.getsockname()[1]
        pidfile, link = root / 'pid', root / 'current'
        args = ['bash', SCRIPT, relay, pidfile, link, a, carrier, '--gateway', bid, str(entry), '3']
        probe = root / 'probe'
        probe.write_text(f'#!{sys.executable}\nimport socket,sys\n'
                         'with socket.create_connection(("127.0.0.1",int(sys.argv[1])),3) as s:\n'
                         '    s.sendall(b"ok")\n    if s.recv(2, socket.MSG_WAITALL)!=b"ok": sys.exit(1)\n')
        probe.chmod(0o700)
        # Hold a connection known to belong to the candidate even after the
        # second (public entry) check forces rollback. It must drain normally.
        late_failure = root / 'late-failure'
        late_failure.write_text(f'''#!{sys.executable}
from pathlib import Path
import sys, time
here = Path(__file__).parent
if int(sys.argv[1]) == {entry}:
    (here / 'public-checked').touch()
    sys.exit(1)
(here / 'private-port').write_text(sys.argv[1])
while not (here / 'connected').exists():
    time.sleep(.02)
''')
        late_failure.chmod(0o700)

        def swap(check):
            p = subprocess.Popen(args, env=dict(os.environ, VLINK_SWAP_PROBE=str(check)), start_new_session=True)
            def cleanup():
                try:
                    os.killpg(p.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                p.wait(timeout=3)
            stack.callback(cleanup)
            return p

        if swap(probe).wait(timeout=10):
            raise RuntimeError('initial start failed')
        old = pidfile.read_text()
        first_log = next(root.glob('pid.*.log'))
        # Same command name but a distinct binary path, as in a real rollout.
        (root / 'next').mkdir()
        args[2] = shutil.copy2(relay, root / 'next' / Path(relay).name)
        pub = subprocess.Popen([publisher, 'register', b, aid, '127.0.0.1', carrier, str(server.server_address[1])])
        stack.callback(stop, pub)
        wait_for(lambda: 'ONLINE' in first_log.read_text())

        def connect():
            return socket.create_connection(('127.0.0.1', entry), timeout=3)

        with connect() as live, connect() as quiet:
            exchange(live)
            exchange(quiet)
            for checker in [shutil.which('false'), late_failure, probe]:
                before = set(root.glob('pid.*.log'))
                candidate = swap(checker)
                held = None
                until = time.monotonic() + 24
                while candidate.poll() is None:
                    if time.monotonic() > until:
                        raise RuntimeError('upgrade stalled')
                    exchange(live)
                    with connect() as fresh:
                        exchange(fresh)
                    portfile = root / 'private-port'
                    if checker == late_failure and not held and portfile.exists() and portfile.stat().st_size:
                        held = stack.enter_context(socket.create_connection(('127.0.0.1', int(portfile.read_text())), 3))
                        exchange(held)
                        (root / 'connected').touch()
                    time.sleep(.03)
                if checker != probe:
                    if not candidate.returncode or pidfile.read_text() != old or link.resolve() != Path(relay).resolve():
                        raise RuntimeError('rollback failed')
                    log, = set(root.glob('pid.*.log')) - before
                    if 'PROBE ' not in log.read_text():
                        raise RuntimeError('failed before reaching the candidate probe')
                    if checker == late_failure:
                        if not held or not (root / 'public-checked').exists():
                            raise RuntimeError('public probe was not exercised')
                        wait_for(lambda: 'DRAINING' in log.read_text())
                        exchange(held)
                        held.close()
                        wait_for(lambda: 'DRAINED (active_work=0)' in log.read_text())
                        exchange(live)
                elif candidate.returncode or pidfile.read_text() == old or link.resolve() != Path(args[2]).resolve():
                    raise RuntimeError('promotion failed')
            # Outlive both the old 30s drain deadline and the old 35s forced kill.
            until = time.monotonic() + 37
            while time.monotonic() < until:
                exchange(live)
                with connect() as fresh:
                    exchange(fresh)
                time.sleep(.25)
            if 'DRAINING' not in first_log.read_text() or 'DRAINED' in first_log.read_text():
                raise RuntimeError('old relay failed to retain the live stream')
            exchange(quiet)
        wait_for(lambda: 'DRAINED (active_work=0)' in first_log.read_text())
        with connect() as fresh:
            exchange(fresh)
        print('rollback, uninterrupted long stream, continuous fresh dials and natural drain passed')


if __name__ == '__main__':
    main(*sys.argv[1:])
