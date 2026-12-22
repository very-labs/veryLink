"""Private pipe fixture for the macOS Swift/Vision tests. No QR data in logs."""
from contextlib import ExitStack
from pathlib import Path
import json
import socket
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools/gateway'))
from console import parse_reply
from types import SimpleNamespace


def run(root, build, stack):
    nas, mac, admin, other = homes = [root / x for x in ('nas', 'mac', 'admin', 'other')]
    gid, oid, aid, _ = subprocess.check_output([build/'gateway_pair', *homes], text=True).splitlines()
    host, name = '127.0.0.1', 'home/mac/dsh'
    with socket.socket() as sock:
        sock.bind((host, 0))
        port = sock.getsockname()[1]
    class Origin(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_HEAD(self):
            clean = self.path == '/' and not self.headers.get('Authorization') and not self.headers.get('Cookie')
            self.send_response(307 if clean else 400)
            self.send_header('Location', '/must-not-follow')
            self.end_headers()

    http = stack.enter_context(ThreadingHTTPServer((host, 0), Origin))
    threading.Thread(target=http.serve_forever, daemon=True).start()
    stack.callback(http.shutdown)
    policy = root / 'policy'
    policy.write_text(f'{name} {oid} 127.0.0.1 {http.server_port}\n')

    def launch(*args):
        p = stack.enter_context(subprocess.Popen([str(x) for x in args], stdin=subprocess.PIPE,
                                                 stdout=subprocess.PIPE, text=True))
        stack.callback(p.terminate)
        if not p.stdout.readline().startswith('READY'):
            raise RuntimeError('process unavailable')
        return p

    launch(build/'vlinkd', nas, host, port, aid, policy, 90)
    publisher = launch(build/'vlink-ctl', mac, host, port, gid)

    def call(command):
        publisher.stdin.write(command + '\n')
        publisher.stdin.flush()
        value = publisher.stdout.readline().strip()
        if value.split(' ')[0] != 'OK':
            raise RuntimeError('command rejected')
        return value

    call('PUBLISH ' + name)
    config = SimpleNamespace(host=host, port=port, gateway=gid)
    for line in sys.stdin:
        cmd = line.strip()
        if cmd == 'invite':
            value = parse_reply(config, ['INVITE', name], call('INVITE ' + name))['payload']
        elif cmd == 'revoke':
            _, device, subject = call(f'GRANTS {name} 1').split()
            if device != subject:
                raise RuntimeError('not a root device')
            call(f'REVOKE {name} {subject}')
            value = subject
        elif cmd == 'home':
            value = str(root / 'wallet')
        elif cmd == 'origin':
            value = f'http://{host}:{http.server_port}'
        else:
            raise RuntimeError('unexpected command')
        print(value, flush=True)


with tempfile.TemporaryDirectory() as tmp, ExitStack() as cleanup:
    run(Path(tmp), Path(sys.argv[1]), cleanup)
