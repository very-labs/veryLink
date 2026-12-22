"""Exercise the real named relay, publisher and caller with disposable identities."""
import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
import re
import socket
import sys
from tempfile import TemporaryDirectory


HOST = '127.0.0.1'
NAME = 'test/studio/echo'
TTL = 3


def check(ok, why):
    if not ok:
        raise RuntimeError(why)


@asynccontextmanager
async def process(*args):
    p = await asyncio.create_subprocess_exec(*(str(a) for a in args),
                                             stdin=asyncio.subprocess.DEVNULL,
                                             stdout=asyncio.subprocess.PIPE)
    try:
        yield p
    finally:
        if p.returncode is None:
            try:
                p.terminate()
                await asyncio.wait_for(p.wait(), 2)
            except asyncio.TimeoutError:
                p.kill()
            except ProcessLookupError:
                pass
        await p.wait()


async def expect(p, text):
    line = (await asyncio.wait_for(p.stdout.readline(), 10)).decode().strip()
    check(line == text, f'expected {text!r}, got {line!r}')


class Forwarder:
    """Opaque TCP forwarder, not a SOCKS server. Never forwards UDP."""
    def __init__(self, port):
        self.port = port
        self.connections = 0
        self.traffic = [0, 0]

    async def copy(self, reader, writer, direction):
        while True:
            data = await reader.read(4096)
            if not data:
                return
            self.traffic[direction] += len(data)
            writer.write(data)
            await writer.drain()

    async def handle(self, reader, writer):
        upstream = None
        tasks = []
        try:
            remote, upstream = await asyncio.open_connection(HOST, self.port)
            self.connections += 1
            tasks = [asyncio.create_task(self.copy(reader, upstream, 0)),
                     asyncio.create_task(self.copy(remote, writer, 1))]
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        except OSError:
            pass  # Relay restart while a publisher is reconnecting.
        finally:
            for task in tasks:
                task.cancel()
            writer.close()
            if upstream:
                upstream.close()
            await asyncio.gather(*tasks, return_exceptions=True)


async def exercise(root, daemon, client, pair, wire):
    homes = [root / role for role in ('relay', 'publisher', 'caller', 'other')]
    relay, publisher, caller, other = homes
    async with process(pair, *homes) as p:
        output, _ = await asyncio.wait_for(p.communicate(), 10)
        keys = output.decode().splitlines()
        check(p.returncode == 0 and len(keys) == len(set(keys)) == 4 and
              all(re.fullmatch('[a-fA-F0-9]{64}', k) for k in keys), 'pairing failed')
    rid, pid, cid, oid = keys
    policy = root / 'policy'
    policy.write_text(f'test/studio/other {pid} {oid}\n{NAME} {pid} {cid}\n')

    with socket.socket() as sock:
        sock.bind((HOST, 0))
        port = sock.getsockname()[1]
        forward = Forwarder(port)
        listener = await asyncio.start_server(forward.handle, HOST, 0)
    args = daemon, relay, port, policy, TTL

    async def dial(via, home=caller, expected=pid, name=NAME, count=1, deny=False):
        async with process(client, 'dial', home, via, rid, expected, name, count) as p:
            data, _ = await asyncio.wait_for(p.communicate(), 40 if count > 1 else 12)
            lines = data.decode().splitlines()
            if deny:
                check(p.returncode > 0 and lines == ['UNAVAILABLE'],
                      f'expected denial for {home.name}/{name}: {p.returncode}, {lines}')
            else:
                check(p.returncode == 0 and lines and set(lines) == {'OK'},
                      f'dial x{count} failed: {p.returncode}, {lines[-3:]}')

    async with listener as proxy:
        via = proxy.sockets[0].getsockname()[1]
        async with process(*args) as server:
            await expect(server, f'READY {port}')
            for home, case in ((other, 'denied'), (publisher, 'expiry')):
                async with process(wire, home, port, rid, case) as probe:
                    check(await asyncio.wait_for(probe.wait(), 10) == 0, case)
            print('registration ACL, replay, generation, unregister and expiry OK', flush=True)
            async with process(client, 'publish', publisher, via, rid, cid, NAME) as pub:
                await expect(pub, 'PUBLISHED')
                first = forward.connections
                check(first > 0, 'publisher bypassed TCP forwarder')
                await dial(port, home=other, deny=True)
                await dial(port, expected=oid, deny=True)
                await dial(port, name='test/studio/missing', deny=True)
                async with process(wire, caller, port, rid, pid) as stalled:
                    await expect(stalled, 'RESERVED')
                    async with process(client, 'dial', caller, port, rid, pid, NAME) as busy:
                        await expect(busy, 'BUSY')
                        check(await asyncio.wait_for(busy.wait(), 3) == 1, 'busy caller exit')
                    check(await asyncio.wait_for(stalled.wait(), 10) == 0, 'bridge not released')
                print('busy reservation protected, abandoned handshake reclaimed', flush=True)
                async with process(wire, caller, port, rid, 'slow', pid) as slow:
                    check(await asyncio.wait_for(slow.wait(), 15) == 0, 'slow reader lost data')
                await dial(port)
                check(forward.connections == first, 'publisher reconnected during lease renewal')
                print('paired caller denied, wrong key/name denied, lease renewed', flush=True)

                server.kill()
                await asyncio.wait_for(server.wait(), 3)
                # R now allows the second caller, but the publisher still must refuse it.
                policy.write_text(f'{NAME} {pid} {cid}\n{NAME} {pid} {oid}\n')
                async with process(*args) as restarted:
                    await expect(restarted, f'READY {port}')
                    await expect(pub, 'PUBLISHED')
                    check(forward.connections > first, 'no publisher reconnect after relay restart')
                    await dial(via, home=other, deny=True)
                    before, traffic = forward.connections, forward.traffic.copy()
                    await dial(via, count=100)
                    check(forward.connections > before and
                          all(new > old for new, old in zip(forward.traffic, traffic)),
                          'expected bidirectional TCP proxy traffic')
                    check(pub.returncode is None and restarted.returncode is None,
                          'publisher or relay exited during churn')
                    print('restart, automatic registration and 100 proxied dials OK')


if __name__ == '__main__':
    if len(sys.argv) != 5:
        sys.exit('usage: named_relay.py VLINK_RELAY VLINK_NAMED NAMED_PAIR NAMED_WIRE')
    with TemporaryDirectory(prefix='vlink-named-') as tmp:
        asyncio.run(asyncio.wait_for(exercise(Path(tmp), *sys.argv[1:]), 90))
