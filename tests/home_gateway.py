"""Local proxy wire equivalent: TLS + authenticated SOCKS5 over a blind veryLink bridge."""
import asyncio
import hashlib
import json
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.dont_write_bytecode = True
from named_relay import HOST, Forwarder, check, expect, process

GATEWAY = Path(__file__).resolve().parents[1] / 'tools/home/gateway.py'
SNI = 'gateway.example.com'
NAME = 'media.home.example.com'
ALIAS = 'hub.home.example.com'
PAYLOAD = b'only-the-NAS-may-see-this/' * 4000


class Carrier(Forwarder):
    paused = False

    async def copy(self, reader, writer, direction):
        while True:
            data = await reader.read(8192)
            if not data:
                return
            if not self.paused:
                writer.write(data)
                await writer.drain()


class Observer(Forwarder):
    def __init__(self, port):
        super().__init__(port)
        self.seen = [bytearray(), bytearray()]

    async def copy(self, reader, writer, direction):
        while True:
            data = await reader.read(8192)
            if not data:
                break
            self.seen[direction].extend(data)
            writer.write(data)
            await writer.drain()


def credentials(root, openssl, entry):
    cert, key, device = [root / n for n in ('cert.pem', 'key.pem', 'private.yaml')]
    subprocess.run([openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN=' + SNI, '-addext', 'subjectAltName=DNS:' + SNI,
                    '-keyout', key, '-out', cert], check=True, stderr=subprocess.DEVNULL)
    issue = [sys.executable, GATEWAY, 'issue', 'phone', 'home.example.com', 'private-upstream',
             '192.0.2.89', SNI, str(entry), cert, device]
    digest = subprocess.check_output(issue, text=True).strip().split()[-1]
    text = device.read_text()
    token = re.search(r'password: "([a-f0-9]{64})"', text).group(1).encode()
    check(hashlib.sha256(token).hexdigest() == digest, 'wrong credential digest')
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    check(fingerprint in text and device.stat().st_mode & 0o077 == 0, 'unsafe device fragment')
    check(subprocess.run(issue, stderr=subprocess.DEVNULL).returncode != 0, 'overwrote token')
    return cert, key, token, digest


async def exercise(root, tool, pair, openssl, registry=None):
    homes = [root / name for name in ('vps', 'nas')]
    vps, nas = subprocess.check_output([pair, *homes], text=True, timeout=10).splitlines()
    check(subprocess.run([pair, *homes], stderr=subprocess.DEVNULL).returncode != 0, 'reused identity home')
    hits = []

    async def lan(reader, writer, tag):
        hits.append(tag)
        try:
            writer.write(tag)
            while True:
                block = await reader.read(8192)
                if not block:
                    break
                writer.write(block)
                await writer.drain()
        finally:
            writer.close()

    a = await asyncio.start_server(lambda r, w: lan(r, w, b'web'), HOST, 0)
    b = await asyncio.start_server(lambda r, w: lan(r, w, b'nas'), HOST, 0)
    with socket.socket() as s, socket.socket() as t, socket.socket() as u:
        for sock in (s, t, u):
            sock.bind((HOST, 0))
        listen, entry, tls = (sock.getsockname()[1] for sock in (s, t, u))
        observer = Observer(entry)
        proxy = await asyncio.start_server(observer.handle, HOST, 0)
        carrier = Carrier(listen)
        tunnel = await asyncio.start_server(carrier.handle, HOST, 0)
    cert, key, token, digest = credentials(root, openssl, entry)
    config = root / 'home.json'
    rules = {'port': tls, 'zone': 'home.example.com', 'routes': {
        'media': {'via': [NAME + ':80'], 'target': [HOST, a.sockets[0].getsockname()[1]]},
        'files': {'via': [ALIAS + ':5001'], 'target': [HOST, b.sockets[0].getsockname()[1]]},
        'private': {'via': [ALIAS + ':5555'], 'target': [HOST, b.sockets[0].getsockname()[1]]}},
        'users': {'phone': {'sha256': digest, 'allow': ['files', 'media']}}}
    config.write_text(json.dumps(rules))
    ctx = ssl.create_default_context(cafile=str(cert))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3

    async def connect(domain, port, tag=None, password=token, kind=3):
        reader, writer = await asyncio.open_connection(HOST, proxy.sockets[0].getsockname()[1],
                                                       ssl=ctx, server_hostname=SNI)
        try:
            writer.write(b'\x05\x02\x00\x02')
            check(await reader.readexactly(2) == b'\x05\x02', 'required auth missing')
            writer.write(b'\x01\x05phone' + bytes([len(password)]) + password)
            auth = await reader.readexactly(2)
            if password != token:
                check(auth == b'\x01\x01', 'bad password accepted')
                return
            check(auth == b'\x01\x00', 'auth rejected')
            target = bytes([len(domain)]) + domain.encode() if kind == 3 else socket.inet_aton(HOST)
            writer.write(bytes([5, 1, 0, kind]) + target + port.to_bytes(2, 'big'))
            code = (await reader.readexactly(10))[1]
            if not tag:
                check(code == (2 if kind == 3 else 8), 'unexpected destination acceptance')
                return
            check(code == 0 and await reader.readexactly(len(tag)) == tag, 'wrong LAN service')
            writer.write(PAYLOAD)
            await writer.drain()
            check(await reader.readexactly(len(PAYLOAD)) == PAYLOAD, 'corrupted transfer')
        finally:
            writer.close()
            await writer.wait_closed()

    ingress = (tool, 'ingress', homes[0], nas, listen, entry)
    if registry:
        ingress = (registry, homes[0], listen, '--gateway', nas, entry, 3)
    ready = f'READY {listen}' if registry else 'READY'
    async with a, b, proxy, tunnel:
        async with process(sys.executable, GATEWAY, 'serve', config, cert, key, '--transport', tool,
                           '--register' if registry else '--publish', homes[1], vps, HOST,
                           tunnel.sockets[0].getsockname()[1]) as gateway:
            await expect(gateway, 'READY')
            async with process(*ingress) as relay:
                await expect(relay, ready)
                await expect(relay, 'ONLINE')
                if registry:
                    await asyncio.sleep(4)  # Cross the initial 3-second lease before opening any business stream.
                    check(carrier.connections == 1, 'lease renewal unexpectedly replaced the carrier')
                try:
                    _, writer = await asyncio.open_connection(HOST, entry, ssl=ctx, server_hostname='wrong.example.com')
                except ssl.SSLCertVerificationError:
                    pass
                else:
                    writer.close()
                    raise RuntimeError('invalid TLS identity accepted')
                await connect(NAME, 80, password=b'not-a-token')
                await connect(ALIAS, 5555)
                await connect(NAME, 5001)
                await connect(HOST, 5001, kind=1)
                check(not hits, 'denied traffic reached LAN')
                await asyncio.gather(connect(NAME, 80, b'web'), connect(ALIAS, 5001, b'nas'))
                check(sorted(hits) == [b'nas', b'web'], 'wrong route')
                print('TLS identity, ACL, parallel named and port routes, server-first + echo OK', flush=True)
            async with process(*ingress) as relay:
                await expect(relay, ready)
                await expect(relay, 'ONLINE')
                await connect(ALIAS, 5001, b'nas')
                check(carrier.connections >= 2, 'publisher failed to reconnect')
                for data in observer.seen:
                    check(len(data) > len(PAYLOAD) and all(secret not in data for secret in
                          (token, NAME.encode(), ALIAS.encode(), PAYLOAD[:64])), 'plaintext at relay')
                print('ingress restart and opaque VPS byte capture OK')
                if registry:
                    carrier.paused = True
                    await asyncio.sleep(4)  # Drop renewals while the relay is still running.
                    check(relay.returncode is None, 'relay exited on expiry')
                    try:
                        _, writer = await asyncio.open_connection(HOST, entry)
                    except ConnectionRefusedError:
                        print('expired registration removed the reverse listener')
                    else:
                        writer.close()
                        raise RuntimeError('entry still listening after lease expiry')


if __name__ == '__main__':
    with TemporaryDirectory(prefix='vlink-home-') as tmp:
        asyncio.run(asyncio.wait_for(exercise(Path(tmp), *sys.argv[1:]), 45))
