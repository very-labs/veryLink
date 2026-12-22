"""Real paired SDK sessions; disposable policy, SQLite store and TCP echo service."""
import asyncio
from contextlib import asynccontextmanager, AsyncExitStack
from pathlib import Path
import socket
import sys
import tempfile

DAEMON, PAIR, PEER = sys.argv[1:]
NAME = 'home/studio/dsh'
OTHER = 'home/studio/files'


def check(ok, msg):
    if not ok:
        raise AssertionError(msg)


async def line(proc):
    data = await asyncio.wait_for(proc.stdout.readline(), 6)
    check(data, 'unexpected child exit')
    return data.decode().strip()


@asynccontextmanager
async def child(*args):
    p = await asyncio.create_subprocess_exec(*map(str, args), stdin=asyncio.subprocess.PIPE,
                                             stdout=asyncio.subprocess.PIPE)
    try:
        yield p
    finally:
        if p.returncode is None:
            p.stdin.close()
            if args[0] == DAEMON:
                p.terminate()
            try:
                await asyncio.wait_for(p.wait(), 3)
            except asyncio.TimeoutError:
                p.kill()
                await p.wait()
        check(p.returncode == 0, 'child failed: ' + str(p.returncode))


async def call(p, request, expected='OK'):
    p.stdin.write((request + '\n').encode())
    answer = (await line(p)).split()
    check(answer and answer[0] == expected, f'{request.split()[0]}: expected {expected}, got {answer[0]}')
    return answer[1:]


async def main(root):
    homes = [root / name for name in ('nas', 'publisher', 'admin', 'other')]
    nas, owner, admin, stranger = homes
    async with child(PAIR, *homes) as pair:
        gid, oid, aid, sid = [await line(pair) for _ in homes]
    phone, app = root / 'phone', root / 'app'
    for home in (phone, app):
        home.mkdir(mode=0o700)
    accepted = []

    async def echo(reader, writer):
        accepted.append(True)
        try:
            while data := await reader.read(1024):
                writer.write(data)
                await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(echo, '127.0.0.1', 0)
    target = server.sockets[0].getsockname()[1]
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    policy = root / 'policy'
    config = f'{NAME} {oid} 127.0.0.1 {target}\n{OTHER} {oid} 127.0.0.1 {target}\n'
    args = (DAEMON, nas, '127.0.0.1', port, aid, policy)
    for bad in (config + config, config.replace('127.0.0.1', '0.0.0.0'), config + 'extra\n'):
        policy.write_text(bad)
        proc = await asyncio.create_subprocess_exec(*map(str, (*args, 60)))
        check(await proc.wait() == 2, 'bad policy accepted')
    policy.write_text(config)

    async def start(stack, ttl=60):
        daemon = await stack.enter_async_context(child(*args, ttl))
        check(await line(daemon) == f'READY {port}', 'gateway not ready')

    async def connect(stack, home, qr='', before=None):
        p = await stack.enter_async_context(child(PEER, home, port, gid))
        key = await line(p)
        if before:
            qr = await before(key)
        p.stdin.write((qr + '\n').encode())
        check(await line(p) == 'READY', 'session failed')
        return p, key

    async with server, AsyncExitStack() as stack:
        await start(stack)
        pub, _ = await connect(stack, owner)
        bad, _ = await connect(stack, stranger)
        await call(bad, f'PUBLISH {NAME}', 'DENIED')
        await call(pub, f'PUBLISH {NAME} 127.0.0.1 22', 'DENIED')
        token, generation, _ = await call(pub, f'PUBLISH {NAME}')
        await call(pub, f'PUBLISH {OTHER}')
        await call(bad, 'LIST 1', 'END')
        check((await call(pub, 'LIST 2')) == [OTHER, oid], 'owner directory')
        await call(pub, f'RENEW {NAME} {token} wrong', 'DENIED')
        await call(pub, f'RENEW {NAME} {token} {generation}')
        await call(bad, f'WITHDRAW {NAME} {token} {generation}', 'DENIED')
        await call(bad, f'INVITE {NAME}', 'DENIED')
        old = (await call(pub, f'INVITE {NAME}'))[0]
        await call(pub, f'INVITE {OTHER}', 'BUSY')
        await call(pub, f'CANCEL {NAME}')
        await call(bad, f'ENROLL {NAME} {old}', 'DENIED')
        ticket, ttl, tcp, qr = await call(pub, f'INVITE {NAME}')
        check(ttl == '120' and int(tcp) == port, 'wrong invitation metadata')
        device, did = await connect(stack, phone, qr)
        await call(device, f'RESOLVE {NAME}', 'DENIED')
        await call(device, f'ENROLL {OTHER} {ticket}', 'DENIED')
        await call(device, f'ENROLL {NAME} {ticket}')
        await call(bad, f'ENROLL {NAME} {ticket}', 'DENIED')
        await call(device, f'RESOLVE {OTHER}', 'DENIED')
        check(await call(device, 'LIST 1') == [NAME, oid], 'filtered directory')
        await call(device, 'LIST 2', 'END')
        other_ticket = (await call(pub, f'INVITE {OTHER}'))[0]
        await call(device, f'ENROLL {OTHER} {other_ticket}')
        check((await call(device, f'STATUS {NAME}'))[0] == oid, 'publisher identity')
        alias, = await call(device, f'RESOLVE {NAME}')
        await call(bad, f'OPEN {alias}', 'CLOSED')
        check(not accepted, 'unauthorized TCP connection')
        await call(device, f'OPEN {alias}', 'OPEN')
        await call(device, 'ECHO', 'ECHO')
        app_ticket = None

        async def delegate(k):
            nonlocal app_ticket
            app_ticket, _, _, pairing = await call(device, f'DELEGATE {NAME} {k}')
            await call(bad, f'ENROLL {NAME} {app_ticket}', 'DENIED')
            return pairing

        client, key = await connect(stack, app, before=delegate)
        await call(client, f'ENROLL {NAME} {app_ticket}')
        await call(client, f'DELEGATE {NAME} {sid}', 'DENIED')
        await call(client, f'REVOKE {NAME} {did}', 'DENIED')
        app_alias, = await call(client, f'RESOLVE {NAME}')
        await call(client, f'OPEN {app_alias}', 'OPEN')
        await call(client, 'ECHO', 'ECHO')
        await call(device, f'REVOKE {NAME} {key}')
        await call(client, 'EOF', 'EOF')
        await call(client, f'RESOLVE {NAME}', 'DENIED')
        await call(device, 'ECHO', 'ECHO')
        ticket = (await call(device, f'DELEGATE {NAME} {key}'))[0]
        await call(client, f'ENROLL {NAME} {ticket}')
        await call(pub, f'WITHDRAW {NAME} {token} {generation}')
        await call(device, 'EOF', 'EOF')
        await call(device, f'RESOLVE {NAME}', 'DENIED')
        fresh, gen, _ = await call(pub, f'PUBLISH {NAME}')
        await call(pub, f'RENEW {NAME} {token} {generation}', 'DENIED')
        await call(device, f'OPEN {alias}', 'CLOSED')
        for cycle in range(6):  # Repeated withdrawal must invalidate old aliases.
            current, = await call(device, f'RESOLVE {NAME}')
            check(current != alias, 'stale route reused')
            await call(device, f'OPEN {current}', 'OPEN')
            await call(device, 'ECHO', 'ECHO')
            if cycle == 5:
                pub.stdin.close()
                check(await pub.wait() == 0, 'publisher did not disconnect')
            else:
                await call(pub, f'WITHDRAW {NAME} {fresh} {gen}')
            await call(device, 'EOF', 'EOF')
            await call(device, f'RESOLVE {NAME}', 'DENIED')
            if cycle != 5:
                fresh, gen, _ = await call(pub, f'PUBLISH {NAME}')

    # Same name and owner, new administrator-selected port: fail closed.
    replacement = 1 if target != 1 else 2
    policy.write_text(config.replace(f' {target}\n', f' {replacement}\n', 1))
    async with AsyncExitStack() as stack:
        await start(stack)
        pub, _ = await connect(stack, owner)
        device, _ = await connect(stack, phone)
        await call(pub, f'PUBLISH {NAME}')
        await call(device, f'RESOLVE {NAME}', 'DENIED')
        await call(device, 'LIST 1', 'END')
        await call(pub, f'PUBLISH {OTHER}')
        await call(device, f'RESOLVE {OTHER}')
    policy.write_text(config)

    async with AsyncExitStack() as stack:
        await start(stack, ttl=2)
        client, _ = await connect(stack, app)
        device, _ = await connect(stack, phone)
        pub, _ = await connect(stack, owner)
        manager, _ = await connect(stack, admin)
        await call(client, f'RESOLVE {NAME}', 'DENIED')
        tok, gen, _ = await call(pub, f'PUBLISH {NAME}')
        await call(client, f'RESOLVE {NAME}', 'DENIED')
        await call(device, f'RESOLVE {NAME}', 'DENIED')
        ticket = (await call(pub, f'INVITE {NAME}'))[0]
        await call(device, f'ENROLL {NAME} {ticket}')
        ticket = (await call(device, f'DELEGATE {NAME} {key}'))[0]
        await call(client, f'ENROLL {NAME} {ticket}')
        await call(client, f'RESOLVE {NAME}')
        await call(device, f'RESOLVE {NAME}')
        await asyncio.sleep(2.1)  # Exercise the real monotonic lease boundary.
        await call(pub, f'RENEW {NAME} {tok} {gen}', 'DENIED')
        await call(device, f'RESOLVE {NAME}', 'DENIED')
        await call(pub, f'PUBLISH {NAME}')
        await call(pub, f'PUBLISH {OTHER}')
        await call(device, f'RESOLVE {OTHER}')
        await call(pub, f'REVOKE_DEVICE {did}', 'DENIED')
        await call(manager, f'REVOKE_DEVICE {did}')
        await call(client, f'RESOLVE {NAME}', 'DENIED')
        await call(device, f'RESOLVE {NAME}', 'DENIED')
        await call(device, f'RESOLVE {OTHER}', 'DENIED')
        await call(device, 'LIST 1', 'END')
    # Each subject/service alias consumes a core forwarding slot (64), even
    # though the gateway can track 128 routes. Use a second subject for #65.
    names = [f'lab/router/check{i}' for i in range(64)]
    policy.write_text(''.join(f'{name} {oid} 127.0.0.1 {target}\n' for name in names))
    async with AsyncExitStack() as stack:
        await start(stack, ttl=60)
        pub, _ = await connect(stack, owner)
        device, _ = await connect(stack, phone)
        manager, _ = await connect(stack, admin)
        aliases = set()
        for name in names:
            await call(pub, f'PUBLISH {name}')
            ticket = (await call(pub, f'INVITE {name}'))[0]
            await call(device, f'ENROLL {name} {ticket}')
            alias, = await call(device, f'RESOLVE {name}')
            aliases.add(alias)
        check(len(aliases) == len(names), 'expected distinct forwarding aliases')
        await call(manager, f'RESOLVE {names[-1]}', 'BUSY')
        check(await call(device, f'RESOLVE {names[-1]}') == [alias], 'full table lost existing route')
        await call(pub, f'REVOKE {names[0]} {did}')
        await call(device, f'RESOLVE {names[0]}', 'DENIED')
        new_alias, = await call(manager, f'RESOLVE {names[-1]}')
        check(new_alias not in aliases, 'recycled alias after freeing a slot')
    print('gateway directory, enrollment, delegation, revocation, lease, restart and capacity OK')


with tempfile.TemporaryDirectory() as tmp:
    asyncio.run(main(Path(tmp)))
