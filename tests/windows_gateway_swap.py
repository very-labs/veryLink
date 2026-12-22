"""Run on Windows with native CPython and the three Win32 executables."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import queue
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

FRONT = Path(__file__).resolve().parents[1] / 'tools/gateway/windows_swap.py'
HOST = '127.0.0.1'


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while block := self.request.recv(65536):
            self.request.sendall(block)


def exchange(sock):
    data = os.urandom(2048)
    sock.sendall(data)
    got = bytearray()
    while len(got) < len(data):
        part = sock.recv(len(data) - len(got))
        if not part:
            raise RuntimeError('stream closed prematurely')
        got.extend(part)
    if got != data:
        raise RuntimeError('data mismatch')


def main(folder):
    if sys.platform != 'win32':
        raise SystemExit('Run with Windows CPython 3.10+ on Windows')
    folder = Path(folder).resolve(strict=True)
    for name in ('vlink-relay.exe', 'vlink_home.exe', 'vlink_pair_local.exe'):
        if not (folder / name).is_file():
            raise FileNotFoundError(folder / name)
    relay = str(folder / 'vlink-relay.exe')
    with tempfile.TemporaryDirectory(prefix='veryLink swap ') as tmp, ExitStack() as stack:
        a, b = subprocess.check_output([folder / 'vlink_pair_local.exe', 'gw', 'nas'],
                                       cwd=tmp, text=True, timeout=20).splitlines()
        server = stack.enter_context(socketserver.ThreadingTCPServer((HOST, 0), Echo))
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        stack.callback(server.shutdown)
        with socket.socket() as x, socket.socket() as y:
            x.bind((HOST, 0))
            y.bind((HOST, 0))
            carrier, entry = str(x.getsockname()[1]), y.getsockname()[1]
        proc = subprocess.Popen([sys.executable, FRONT, relay, 'gw', b, carrier, str(entry), '--ttl', '3'],
                                cwd=tmp, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        replies = queue.Queue()

        def collect():
            for line in proc.stdout:
                replies.put(line)
            replies.put('')

        def send(value):
            print(json.dumps(value), file=proc.stdin, flush=True)

        def receive(timeout=10):
            line = replies.get(timeout=timeout)
            if not line:
                raise RuntimeError('supervisor exited early')
            return json.loads(line)

        def finish():
            if proc.poll() is None:
                proc.stdin.close()
                try:
                    proc.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

        stack.callback(finish)
        threading.Thread(target=collect, daemon=True).start()
        initial = receive()
        if initial['result'] != 'READY':
            raise RuntimeError(initial)
        pub = subprocess.Popen([folder / 'vlink_home.exe', 'register', 'nas', a, HOST, carrier,
                                str(server.server_address[1])], cwd=tmp)
        stack.callback(pub.wait, timeout=5)
        stack.callback(pub.terminate)

        def connect():
            return socket.create_connection((HOST, entry), timeout=3)

        deadline = time.monotonic() + 15
        while True:
            try:
                with connect() as test:
                    exchange(test)
                break
            except (OSError, RuntimeError):
                if time.monotonic() >= deadline or pub.poll() is not None:
                    raise
                time.sleep(.1)

        def drained():
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                send('status')
                state = receive()
                if state['result'] != 'RUNNING':
                    raise RuntimeError(state)
                if not state['draining']:
                    return
                time.sleep(.15)
            raise RuntimeError('retired process still alive')

        with connect() as live, connect() as quiet:
            exchange(live)
            exchange(quiet)
            for fail_port in (-1, entry, 0):
                script = Path(tmp) / f'probe {fail_port}.py'
                script.write_text(f'''import socket, sys
port = int(sys.argv[1])
with socket.create_connection(('127.0.0.1', port), timeout=3) as s:
    s.sendall(b'x')
    if s.recv(1) != b'x': raise RuntimeError('probe echo failed')
    if {fail_port} in (-1, port):
        open('failed-{fail_port}', 'w').close()
        sys.exit(1)
''', encoding='utf-8')
                send({'binary': relay, 'probe': str(script)})
                deadline = time.monotonic() + 42
                while replies.empty():
                    if time.monotonic() > deadline:
                        raise RuntimeError('handoff stuck')
                    exchange(live)
                    with connect() as fresh:
                        exchange(fresh)
                    time.sleep(.03)
                result = receive()
                if fail_port:
                    if (result['result'] != 'ERROR' or result['active'] != initial['active'] or
                            not (Path(tmp) / f'failed-{fail_port}').exists()):
                        raise RuntimeError(result)
                    drained()
                elif (result['result'] != 'COMMITTED' or result['active'] == initial['active'] or
                      result['draining'] != initial['active']):
                    raise RuntimeError(result)
            deadline = time.monotonic() + 37
            while time.monotonic() < deadline:
                exchange(live)
                with connect() as fresh:
                    exchange(fresh)
                time.sleep(.25)
            exchange(quiet)
        drained()
        with connect() as fresh:
            exchange(fresh)
        send('stop')
        if proc.wait(timeout=12):
            raise RuntimeError('unclean supervisor shutdown')
        print('PASS: private/public rollback, active + idle streams, new dials and natural drain')


if __name__ == '__main__':
    main(*sys.argv[1:])
