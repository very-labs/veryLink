"""Check isolated registration tables and independent lifetimes on loopback."""
from contextlib import contextmanager
import select
import socket
import subprocess
import sys


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def stop(p):
    if p.poll() is None:
        p.terminate()
    try:
        check(p.wait(timeout=3) == 0, 'service failed')
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
        raise


@contextmanager
def service(exe, role, host):
    with subprocess.Popen([exe, host, '0'], stdout=subprocess.PIPE, text=True) as p:
        try:
            check(select.select([p.stdout], [], [], 3)[0], 'startup timeout')
            kind, addr, port = p.stdout.readline().split()
            check((kind, addr) == (role, host) and int(port) > 0, 'incorrect listener')
            yield p, (addr, int(port))
        finally:
            stop(p)


def exercise(host, version, stop_coord):
    family = socket.AF_INET6 if host == '::1' else socket.AF_INET
    with service(sys.argv[1], 'coordinator', host) as (cp, coord), \
            service(sys.argv[2], 'relay', host) as (rp, relay), \
            socket.socket(family, socket.SOCK_DGRAM) as a, socket.socket(family, socket.SOCK_DGRAM) as b:
        for client in (a, b):
            client.bind((host, 0))
            client.settimeout(1)
        aid, bid = b'A' * 32, b'B' * 32
        legacy = version == b'RV01'
        observed = socket.inet_pton(family, host)
        port = a.getsockname()[1].to_bytes(2, 'big')
        tx = b'' if legacy else b'transaction!'
        lookup = version + (b'\x02' if legacy else b'\x04') + aid + tx
        result = version + (b'\x82' if legacy else b'\x84') + aid + tx
        family_tag = b'\x04' if family == socket.AF_INET else b'\x06'
        result += b'\x01' + (observed + port) * 2 if legacy else family_tag + port + observed
        data = bytes(range(200)) * 7
        payload = len(data).to_bytes(2, 'big') + data
        forward = version + b'\x03' + aid + payload

        def expect(client, address, packet):
            data, source = client.recvfrom(2048)
            check(source[:2] == address and data == packet, 'unexpected source or payload')

        def register(address):
            for client, identity in ((a, aid), (b, bid)):
                client.sendto(version + b'\x01' + identity + (b'\0' if legacy else b'') + b'\0\x3c', address)
                expect(client, address, version + b'\x81\0')

        def query():
            b.sendto(lookup, coord)
            expect(b, coord, result)

        def deliver():
            b.sendto(forward, relay)
            expect(a, relay, version + b'\x83' + bid + payload)

        register(coord)
        query()
        b.sendto(forward, relay)  # coordinator registrations do not count
        register(relay)
        b.sendto(forward, coord)
        b.sendto(lookup, relay)
        if not legacy:
            b.sendto(version + b'\x02' + aid, relay)
        check(not select.select([a, b], [], [], .05)[0], 'cross-role response')
        query()
        deliver()
        if stop_coord:
            stop(cp)
            deliver()
        else:
            stop(rp)
            query()


if __name__ == '__main__':
    for binary in sys.argv[1:]:
        for args in [('0.0.0.0', '0'), ('::', '0'), ('::1', '65536'), ('127.0.0.1', '-1')]:
            check(subprocess.run([binary, *args], timeout=3).returncode == 2, 'invalid arguments accepted')
    for address, wire in [('127.0.0.1', b'RV01'), ('127.0.0.1', b'RV02'), ('::1', b'RV02')]:
        for coord_first in (True, False):
            exercise(address, wire, coord_first)
    print('6 independent coordinator/relay lifetime checks passed')
