"""Isolated console → stdio SDK → NAS → fresh device. No browser or external network."""
import http.client
import base64
import importlib.util
import json
from contextlib import contextmanager, ExitStack
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile

DAEMON, PAIR, PEER, CTL, CONSOLE, TYPED = sys.argv[1:]
NAME = 'home/desktop/dsh'
LOOP = '127.0.0.1'


def check(condition, message):
    if not condition:
        raise AssertionError(message)


@contextmanager
def process(*args, server=False):
    p = subprocess.Popen(list(map(str, args)), stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
    try:
        yield p
    finally:
        p.stdin.close()
        if server and p.poll() is None:
            p.terminate()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
            raise
        p.stdout.close()
        check(p.returncode == 0, f'{Path(args[0]).name} exited {p.returncode}')


def line(p, text=None):
    if text is not None:
        p.stdin.write((text + '\n').encode())
    check(select.select([p.stdout], [], [], 7)[0], 'child did not reply')
    data = p.stdout.readline().decode().strip()
    check(data, 'empty child reply')
    return data


def main(root):
    nas, owner, admin, stranger = homes = [root / d for d in ('nas', 'mac', 'admin', 'other')]
    gid, oid, aid, _ = subprocess.check_output([PAIR, *homes], text=True).splitlines()
    with socket.socket() as probe:
        probe.bind((LOOP, 0))
        port = probe.getsockname()[1]
    policy = root / 'policy'
    policy.write_text(f'{NAME} {oid} 127.0.0.1 3091\n')
    secret = root / 'web.secret'
    with ExitStack() as stack:
        def launch(*args, **kw):
            return stack.enter_context(process(*args, **kw))

        daemon = launch(DAEMON, nas, LOOP, port, aid, policy, 60, server=True)
        check(line(daemon) == f'READY {port}', 'gateway startup')
        subprocess.run([TYPED, owner, str(port), gid, oid, NAME], check=True, timeout=10)
        # Another paired identity is still the wrong peer for this address.
        wrong = subprocess.run([CTL, stranger, LOOP, str(port), oid], input=b'LIST 1\n',
                               stdout=subprocess.PIPE, timeout=8)
        check(wrong.returncode != 0 and not wrong.stdout, 'gateway key mismatch accepted')
        pub = launch(CTL, owner, LOOP, port, gid)
        check(line(pub) == 'READY', 'publisher control session')
        check(line(pub, f'PUBLISH {NAME}').startswith('OK '), 'publish')
        viewer = launch(CTL, stranger, LOOP, port, gid)
        check(line(viewer) == 'READY', 'stranger control session')
        check(line(viewer, f'GRANTS {NAME} 1') == 'DENIED', 'unauthorized inspection')
        check(line(viewer, 'LIST 1') == 'END', 'unauthorized discovery')
        console = launch(sys.executable, '-B', CONSOLE, '--client', CTL, '--home', admin,
                         '--gateway', gid, '--host', LOOP, '--port', port, '--listen', 0,
                         '--secret-file', secret, server=True)
        ready = line(console).split()
        check(ready[0] == 'READY', 'console startup')
        web = int(ready[1])
        check(secret.stat().st_mode & 0o777 == 0o600, 'unsafe console secret file')
        token = secret.read_text().strip()
        check(len(token) >= 32, 'short console token')
        origin = f'http://{LOOP}:{web}'

        def request(obj=None, status=200, **overrides):
            conn = http.client.HTTPConnection(LOOP, web, timeout=10)
            try:
                if obj is None:
                    conn.request('GET', '/')
                else:
                    headers = {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json',
                               'Origin': origin, **overrides}
                    conn.request('POST', '/api', json.dumps(obj), headers)
                res = conn.getresponse()
                body = res.read()
                check(res.status == status, f'HTTP status {res.status}, expected {status}')
                check(token.encode() not in body, 'secret leaked in response')
                check('no-store' in res.getheader('Cache-Control', ''), 'cacheable response')
                if obj is None:
                    check(res.getheader('Content-Security-Policy'), 'missing CSP')
                    return
                if status == 200:
                    return json.loads(body)
            finally:
                conn.close()

        request()
        ls = {'op': 'LIST', 'n': 1}
        request(ls, 403, Host='wrong.invalid')
        request(ls, 403, Origin='https://wrong.invalid')
        request(ls, 401, Authorization='Bearer invalid')
        request({'op': 'INVITE', 'service': NAME + '\nLIST 1'}, 400)
        request({'op': 'PUBLISH', 'service': NAME}, 400)
        check(request(ls)['fields'] == [NAME, oid], 'web directory')

        def cmd(op, expected='OK', **fields):
            if op != 'REVOKE_DEVICE':
                fields['service'] = NAME
            result = request({'op': op, **fields})
            check(result['status'] == expected, f'{op} status')
            return result

        check(cmd('STATUS')['fields'][0] == oid, 'status publisher')
        cmd('GRANTS', 'END', n=1)
        first = cmd('INVITE')
        # Administrators replace a pending invitation; a publisher still gets
        # BUSY (covered in gateway_auth). Cancellation targets the replacement.
        replacement = cmd('INVITE')
        superseded = json.loads(first['payload'])['ticket']
        canceled = json.loads(replacement['payload'])['ticket']
        check(superseded != canceled, 'replacement reused the pending ticket')
        cmd('CANCEL')
        inv = cmd('INVITE')
        if importlib.util.find_spec('qrcode'):
            prefix = 'data:image/svg+xml;base64,'
            check(inv['qr'] and inv['qr'].startswith(prefix), 'missing local QR image')
            svg = base64.b64decode(inv['qr'][len(prefix):], validate=True)
            check(b'<svg' in svg and b'<path' in svg, 'invalid local QR image')
        else:
            check(inv['qr'] is None, 'nonlocal QR image')
        qr = json.loads(inv['payload'])
        check(qr['v'] == 1 and qr['service'] == NAME and qr['port'] == port and
              qr['host'] == LOOP and qr['gateway'] == gid and inv['ttl'] == 120, 'invitation metadata')
        phone = root / 'phone'
        phone.mkdir(mode=0o700)
        mobile = launch(PEER, phone, port, gid)
        did = line(mobile)
        check(line(mobile, qr['pair']) == 'READY', 'fresh SDK pairing')
        check(line(mobile, f'ENROLL {NAME} {superseded}') == 'DENIED', 'superseded enrollment')
        check(line(mobile, f'ENROLL {NAME} {canceled}') == 'DENIED', 'canceled enrollment')
        check(line(mobile, f"ENROLL {NAME} {qr['ticket']}") == 'OK', 'fresh enrollment')
        check(cmd('GRANTS', n=1)['fields'] == [did, did], 'web grant')
        check(line(mobile, f'GRANTS {NAME} 1') == 'DENIED', 'client grant inspection')
        cmd('REVOKE', key=did)
        cmd('GRANTS', 'END', n=1)
        check(line(mobile, f'RESOLVE {NAME}') == 'DENIED', 'revoked device still authorized')
        cmd('REVOKE_DEVICE', key=did)
    check(not secret.exists(), 'leftover secret file')
    print('console, pairing, directory and grant administration OK')


with tempfile.TemporaryDirectory() as tmp:
    main(Path(tmp))
