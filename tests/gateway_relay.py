"""No external services: real directory and named relay, temporary loopback HTTP origin."""
import asyncio
import json
from contextlib import AsyncExitStack, ExitStack
from pathlib import Path
import socket
import os
import sys
import tempfile

GW, RELAY, PAIR, CTL, ACCESS, READONLY = sys.argv[1:]
IP = '127.0.0.1'
ROUTE, SERVICE = 'lab/router/entry', 'lab/work/files'
BODY = bytes(range(256)) * 512


def check(ok, why):
    if not ok:
        raise AssertionError(why)


async def stop(p):
    if p.returncode is None:
        try:
            p.terminate()
            await asyncio.wait_for(p.wait(), 3)
        except asyncio.TimeoutError:
            p.kill()
        except ProcessLookupError:
            pass
    await p.wait()


async def line(p, prefix):
    value = (await asyncio.wait_for(p.stdout.readline(), 10)).decode().strip().split()
    check(value[:len(prefix.split())] == prefix.split(), f'expected {prefix}, process status {p.returncode}')
    return value[len(prefix.split()):]


async def call(p, text, result='OK'):
    p.stdin.write((text + '\n').encode())
    return await line(p, result)


async def run(root, stack):
    async def start(*args, **options):
        p = await asyncio.create_subprocess_exec(*map(str, args), stdin=asyncio.subprocess.PIPE,
                                                 stdout=asyncio.subprocess.PIPE, **options)
        stack.push_async_callback(stop, p)
        return p

    server_hits = []
    async def origin(reader, writer):
        try:
            while True:
                data = await reader.readuntil(b'\r\n\r\n')
                if data != b'GET /fixture HTTP/1.1\r\nHost: fixture.invalid\r\n\r\n':
                    return
                server_hits.append(True)
                writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: 131072\r\n\r\n' + BODY)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    server = await stack.enter_async_context(await asyncio.start_server(origin, IP, 0))
    target = server.sockets[0].getsockname()[1]
    with ExitStack() as ports:
        values = []
        for i in range(2):
            sock = ports.enter_context(socket.socket())
            sock.bind((IP, 0))
            values.append(sock.getsockname()[1])
        local, via = values
    homes = [root / x for x in ('nas', 'relay', 'user', 'admin', 'owner')]
    nas, relay, user, admin, owner = homes
    provision = await start(PAIR, '--gateway', *homes)
    out, _ = await provision.communicate()
    check(provision.returncode == 0, 'provision')
    gid, rid, uid, aid, oid = out.decode().splitlines()
    routes, policy = root / 'routes', root / 'policy'
    routes.write_text(f'{ROUTE} {gid} {uid}\n')
    policy.write_text(f'{SERVICE} {oid} {IP} {target}\n')

    async def broker():
        p = await start(RELAY, relay, via, routes, 3, stderr=asyncio.subprocess.PIPE,
                        env=dict(os.environ, VLINK_METRICS_SECONDS='1'))
        await line(p, f'READY {via}')
        return p

    async def access(allowed):
        p = await start(ACCESS, user, IP, via, rid, gid, ROUTE, SERVICE)
        if not allowed:
            check(await asyncio.wait_for(p.wait(), 10) == 1 and not await p.stdout.read(), 'ungranted access')
            return
        port, = await line(p, 'READY')
        return p, int(port)

    async def fetch(port):
        r, w = await asyncio.open_connection(IP, port)
        stack.callback(w.close)
        w.write(b'GET /fixture HTTP/1.1\r\nHost: fixture.invalid\r\n\r\n')
        await w.drain()
        check(await r.readuntil(b'\r\n\r\n') == b'HTTP/1.1 200 OK\r\nContent-Length: 131072\r\n\r\n', 'HTTP')
        check(await r.readexactly(len(BODY)) == BODY, 'response corruption')
        return r

    async def closed(reader):
        try:
            check(not await asyncio.wait_for(reader.read(1), 4), 'stream remained open')
        except ConnectionResetError:
            pass

    args = (GW, nas, IP, local, aid, policy, 60, '--relay', IP, via, rid)
    # An admin may be a consumer but may not be the relay itself.
    invalid = await start(*args[:-1], aid, uid, ROUTE)
    check(await asyncio.wait_for(invalid.wait(), 5) == 2, 'admin accepted as relay')
    admin_consumer = await start(*args, aid, ROUTE)
    await line(admin_consumer, f'READY {local}')
    await stop(admin_consumer)
    gateway = await start(*args, uid, ROUTE, stderr=asyncio.subprocess.PIPE,
                          env=dict(os.environ, VLINK_RELAY_IDLE_SECONDS='2', VLINK_METRICS_SECONDS='1'))
    await line(gateway, f'READY {local}')
    pub = await start(CTL, owner, IP, local, gid)
    await line(pub, 'READY')
    manager = await start(CTL, admin, IP, local, gid)
    await line(manager, 'READY')
    token, generation, _ = await call(pub, 'PUBLISH ' + SERVICE)
    await call(manager, 'STATUS ' + SERVICE)
    middle = await broker()
    await line(gateway, 'RELAY ONLINE')
    empty = await start(READONLY, user, via, rid, gid, ROUTE, SERVICE, '--empty')
    check(await asyncio.wait_for(empty.wait(), 10) == 0, 'empty directory probe')
    await access(False)
    check(not server_hits, 'access before grant')
    async def enroll():
        ticket = (await call(pub, 'INVITE ' + SERVICE))[0]
        consumer = await start(CTL, user, IP, local, gid)
        await line(consumer, 'READY')
        await call(consumer, f'ENROLL {SERVICE} {ticket}')
        consumer.stdin.close()
        check(await consumer.wait() == 0, 'local enrollment')
    await enroll()
    readonly = await start(READONLY, user, via, rid, gid, ROUTE, SERVICE, oid)
    check(await asyncio.wait_for(readonly.wait(), 10) == 0, 'relay must be read-only')
    idle, _ = await access(True)
    check(await asyncio.wait_for(idle.wait(), 6) == 1, 'idle client occupied the route')
    client, port = await access(True)
    a, b = await asyncio.gather(fetch(port), fetch(port))
    # Outlive the three-second registration lease on the same connection.
    await asyncio.sleep(3.2)
    c = await fetch(port)
    await stop(middle)
    await line(gateway, 'RELAY OFFLINE')
    reports = [json.loads(row) for row in (await middle.stderr.read()).splitlines() if row.startswith(b'{')]
    check(any(row['registrations'] == row['bridges'] == 1 and row['tx_bytes'] > 0 and row['rx_bytes'] > 0
              for row in reports), 'missing bridge metrics')
    await asyncio.gather(*(closed(r) for r in (a, b, c)))
    check(await client.wait() == 1, 'unexpected automatic replay')
    await call(pub, 'STATUS ' + SERVICE)
    await broker()
    await line(gateway, 'RELAY ONLINE')
    client, port = await access(True)
    stream = await fetch(port)
    # A configured infrastructure consumer cannot be dropped globally, but
    # its grant for this non-infrastructure service can still be withdrawn.
    await call(manager, f'REVOKE_DEVICE {uid}', 'DENIED')
    await call(manager, f'REVOKE {SERVICE} {uid}')
    await closed(stream)
    check(await asyncio.wait_for(client.wait(), 4) == 1, 'client survived revocation')
    await access(False)
    await enroll()
    client, port = await access(True)
    stream = await fetch(port)
    await call(pub, f'WITHDRAW {SERVICE} {token} {generation}')
    await closed(stream)
    check(await asyncio.wait_for(client.wait(), 4) == 1, 'client survived withdrawal')
    check(len(server_hits) == 5, 'requests lost or replayed')
    async def metrics():
        while raw := await gateway.stderr.readline():
            if not raw.startswith(b'{'):
                continue
            row = json.loads(raw)
            check(0 <= row['online_ms'] <= row['elapsed_ms'], 'online time inconsistent')
            if row['online'] and row['disconnects'] and row['idle_closes'] and row['last_error']:
                return True
        return False
    check(await asyncio.wait_for(metrics(), 4), 'missing recovery metrics')
    print('gateway relay: 5 HTTP transfers, concurrent streams, renewal, restart, revocation and withdrawal OK')


async def main():
    with tempfile.TemporaryDirectory() as tmp:
        async with AsyncExitStack() as stack:
            await asyncio.wait_for(run(Path(tmp), stack), 55)


asyncio.run(main())
