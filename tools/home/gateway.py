#!/usr/bin/env python3
"""NAS-only TLS endpoint. SOCKS5 CONNECT selects a preconfigured service, never a dial address."""
import argparse
import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import signal
import ssl
import stat
import subprocess
import tempfile
import time


LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')
NETWORKS = tuple(map(ipaddress.ip_network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
                                           '127.0.0.0/8', 'fc00::/7', '::1/128')))


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def unique(items):
    result = {}
    for k, v in items:
        check(k not in result, 'duplicate JSON key')
        result[k] = v
    return result


def valid_port(n):
    return type(n) is int and 0 < n < 65536


def domain(host):
    return 0 < len(host) <= 253 and all(LABEL.fullmatch(p) for p in host.split('.'))


def load(path):
    cfg = json.loads(path.read_text(), object_pairs_hook=unique)
    check(set(cfg) == {'port', 'zone', 'routes', 'users'} and valid_port(cfg['port']), 'invalid config')
    zone = cfg['zone']
    check(domain(zone) and '.' in zone and not zone.split('.')[-1].isdigit(), 'invalid zone')
    routes = {}
    for service, rule in cfg['routes'].items():
        check(LABEL.fullmatch(service) and set(rule) == {'via', 'target'}, 'invalid route')
        addr, port = rule['target']
        check(isinstance(addr, str) and '%' not in addr and valid_port(port), 'invalid target')
        ip = ipaddress.ip_address(addr)
        check(any(ip in net for net in NETWORKS), 'target must be LAN or loopback')
        check(not (ip.is_loopback and port == cfg['port']), 'gateway cannot target itself')
        check(isinstance(rule['via'], list) and rule['via'], 'empty route')
        for text in rule['via']:
            host, sep, number = text.partition(':')
            check(sep and domain(host) and host.endswith('.' + zone), 'alias outside zone')
            check(number.isascii() and number.isdigit() and valid_port(int(number)), 'invalid port')
            key = (host, int(number))
            check(key not in routes, 'duplicate alias')
            routes[key] = (service, str(ip), port)
    check(routes and cfg['users'], 'no access configured')
    for user, entry in cfg['users'].items():
        check(LABEL.fullmatch(user) and set(entry) == {'sha256', 'allow'}, 'invalid user')
        check(re.fullmatch('[a-f0-9]{64}', entry['sha256']), 'invalid token hash')
        check(isinstance(entry['allow'], list) and entry['allow'] and
              all(k in cfg['routes'] for k in entry['allow']), 'invalid service grant')
    return cfg['port'], routes, cfg['users']


def discover(interface):
    """Collect IPv4 mDNS candidates only. Never treat advertisements as grants."""
    check(re.fullmatch(r'[A-Za-z0-9_.-]{1,32}', interface), 'invalid interface')
    result = subprocess.run(['avahi-browse', '-a', '-r', '-t', '-p'],
                            capture_output=True, timeout=20, check=True)
    found = set()
    for line in result.stdout.decode('utf8', 'replace').splitlines():
        f = line.split(';')
        if len(f) < 9 or f[:3] != ['=', interface, 'IPv4']:
            continue
        host = f[6].lower().rstrip('.')
        try:
            ip = ipaddress.IPv4Address(f[7])
        except ValueError:
            continue
        if host.endswith('.local') and domain(host) and any(ip in n for n in NETWORKS[:3]):
            found.add((host, str(ip)))
    return sorted(found)


def resolve_device(machines, machine, interface, hostname=None, expected=None):
    host = machines.get(machine)
    if hostname is not None:
        check(host is None or host == hostname.lower(), 'machine name reserved for another host')
        host = hostname.lower()
    check(host is not None, 'machine not in catalog')
    addresses = {ip for h, ip in discover(interface) if h == host}
    check(len(addresses) == 1 and (expected is None or expected in addresses),
          'missing, ambiguous or changed discovery address')
    return addresses.pop()


class Registry:
    """Owner-only sidecar; static configuration is never rewritten."""
    def __init__(self, config, routes, users, listen_port=None):
        self.listen_port = listen_port
        self.path = config.with_name(config.name + '.leases')
        self.catalog = config.with_name(config.name + '.catalog')
        self.static, self.users = routes, users

    def configured(self):
        catalog = self.owner_json(self.catalog)
        if not catalog:
            return {}, {}
        check(set(catalog) == {'machines', 'services'}, 'invalid catalog')
        machines = catalog['machines']
        check(isinstance(machines, dict) and isinstance(catalog['services'], dict), 'invalid catalog')
        for name, host in machines.items():
            check(LABEL.fullmatch(name) and domain(host) and host.endswith('.local'), 'invalid device')
        active = {}
        for name, item in catalog['services'].items():
            check(LABEL.fullmatch(name) and set(item) == {'machine','port','user','local'}, 'invalid service')
            check(item['machine'] in machines and type(item['local']) is bool, 'unknown device')
            check(item['port'] is None or valid_port(item['port']), 'invalid configured port')
            if item['user'] is None:
                continue  # Inventory only. Never dial a discovered address automatically.
            check(item['user'] in self.users and item['local'] and item['machine'] == 'nas'
                  and valid_port(item['port']) and item['port'] != self.listen_port,
                  'only approved NAS-local services can be fixed')
            check((name + '.router.vps', 80) not in self.static, 'static name conflict')
            active[name] = dict(item, ip='127.0.0.1')
        return machines, active

    def validate(self, entries, check_active=True):
        check(type(entries) is dict and len(entries) <= 128, 'invalid directory')
        keys = set(self.static)
        machines = {}
        for name, entry in entries.items():
            check(LABEL.fullmatch(name) and set(entry) == {'machine', 'ip', 'port', 'user', 'expires'},
                  'invalid registration')
            machine, ip = entry['machine'], ipaddress.IPv4Address(entry['ip'])
            check(LABEL.fullmatch(machine) and str(ip) == entry['ip'] and any(ip in n for n in NETWORKS[:3]),
                  'expected private LAN address')
            check(valid_port(entry['port']) and type(entry['user']) is str and type(entry['expires']) is int,
                  'invalid port, user or expiry')
            if not check_active:
                continue
            check(machines.setdefault(machine, ip) == ip, 'ambiguous machine')
            check(entry['user'] in self.users, 'invalid port, user or expiry')
            for key in self.aliases(name, entry):
                check(key not in keys, 'duplicate alias')
                keys.add(key)

    @staticmethod
    def aliases(name, entry):
        return ((name + '.router.vps', 80), (entry['machine'] + '.machine.vps', entry['port']))

    @staticmethod
    def owner_json(path):
        try:
            info = path.lstat()
        except FileNotFoundError:
            return {}
        check(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077
              and info.st_size <= 65536, 'unsafe directory file')
        return json.loads(path.read_text(), object_pairs_hook=unique)

    def read(self):
        entries = self.owner_json(self.path)
        self.validate(entries, check_active=False)
        now = time.time()
        live = {k: v for k, v in entries.items() if v['expires'] > now}
        self.validate(live, check_active=True)
        return live

    def update(self, name, entry):
        import fcntl
        parent = self.path.parent.stat()
        check(parent.st_uid == os.geteuid() and not parent.st_mode & 0o077, 'need private config directory')
        lock_path = self.path.parent.joinpath(self.path.name + '.lock')
        fd = os.open(lock_path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            entries = self.read()
            if entry is None:
                entries.pop(name, None)
            else:
                check(name not in entries, 'already registered; remove first')
                catalog = self.owner_json(self.catalog)
                check(name not in catalog.get('services', {}), 'configured name reserved')
                entries[name] = entry
            self.validate(entries)
            with tempfile.TemporaryDirectory(dir=self.path.parent) as tmp:
                new = Path(tmp) / 'leases'
                data = json.dumps(entries).encode()
                check(len(data) <= 65536, 'directory full')
                new.write_bytes(data)
                new.chmod(0o600)
                os.replace(new, self.path)

    def lookup(self, key, user):
        _, configured = self.configured()
        for name, entry in configured.items():
            if key == (name + '.router.vps', 80):
                return (name, entry) if entry['user'] == user else None
        for name, entry in self.read().items():
            if entry['user'] == user and key in self.aliases(name, entry):
                return name, entry
        return None

    async def watch(self, name, entry, task):
        try:
            while (self.configured()[1] if 'local' in entry else self.read()).get(name) == entry:
                await asyncio.sleep(1)
        except (ValueError, OSError, TypeError, KeyError, AttributeError):
            pass
        task.cancel()


async def field(reader):
    n = (await reader.readexactly(1))[0]
    if not n:
        raise ValueError('empty field')
    return await reader.readexactly(n)


def status(code):
    return bytes((5, code, 0, 1)) + bytes(6)


async def select_target(reader, writer, routes, users, registry):
    read = reader.readexactly
    if await read(1) != b'\x05' or 2 not in await field(reader):
        writer.write(b'\x05\xff')
        return None
    writer.write(b'\x05\x02')
    if await read(1) != b'\x01':
        return None
    name = (await field(reader)).decode('ascii')
    supplied = hashlib.sha256(await field(reader)).hexdigest()
    user = users.get(name)
    if not hmac.compare_digest(supplied, user['sha256'] if user else '0' * 64) or not user:
        writer.write(b'\x01\x01')
        return None
    writer.write(b'\x01\x00')
    version, command, reserved, kind = await read(4)
    if (version, command, reserved) != (5, 1, 0) or kind != 3:
        writer.write(status(7 if command != 1 else 8))
        return None
    host = (await field(reader)).decode('ascii').lower()
    port = int.from_bytes(await read(2), 'big')
    route = routes.get((host, port))
    if not route:
        lease = registry.lookup((host, port), name)
        if lease:
            return (lease[1]['ip'], lease[1]['port']), lease
    if not route or route[0] not in user['allow']:
        writer.write(status(2))
        return None
    return route[1:], None


async def bridge(a, b):
    loop = asyncio.get_running_loop()
    last = loop.time()

    async def copy(reader, writer):
        nonlocal last
        while True:
            data = await reader.read(32768)
            if not data:
                if writer.can_write_eof():
                    writer.write_eof()
                return
            writer.write(data)
            await asyncio.wait_for(writer.drain(), 30)
            last = loop.time()

    tasks = [asyncio.create_task(copy(a[0], b[1])), asyncio.create_task(copy(b[0], a[1]))]
    try:
        while True:
            done, _ = await asyncio.wait(tasks, timeout=60, return_when=asyncio.FIRST_COMPLETED)
            if done:
                # A TLS stream cannot signal a plain TCP half-close to the caller.
                if tasks[0] in done and not tasks[0].exception() and tasks[1] not in done:
                    await asyncio.wait_for(tasks[1], 10)
                return
            if loop.time() - last > 600:
                return
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def serve(args):
    port, routes, users = load(args.config)
    registry = Registry(args.config, routes, users, port)
    check(getattr(ssl, 'HAS_TLSv1_3', False), 'use Python 3.9+ with TLS 1.3 support')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(args.cert, args.key)
    slots = asyncio.Semaphore(16)

    async def handle(reader, writer):
        upstream = None
        watcher = None
        try:
            if slots.locked():
                return
            async with slots:
                selected = await asyncio.wait_for(select_target(reader, writer, routes, users, registry), 8)
                if not selected:
                    return
                target, lease = selected
                if lease:
                    watcher = asyncio.create_task(registry.watch(*lease, asyncio.current_task()))
                try:
                    upstream = await asyncio.wait_for(asyncio.open_connection(*target), 5)
                except (OSError, asyncio.TimeoutError):
                    writer.write(status(5))
                    return
                writer.write(status(0))
                await bridge((reader, writer), upstream)
        except (ValueError, OSError, asyncio.IncompleteReadError, asyncio.TimeoutError):
            pass
        finally:
            if watcher:
                watcher.cancel()
            if upstream:
                upstream[1].close()
            writer.close()

    server = await asyncio.start_server(handle, '127.0.0.1', port, ssl=context, ssl_handshake_timeout=8)
    async with server:
        if not (args.publish or args.register):
            print('READY', flush=True)
            await server.serve_forever()
            return
        loop = asyncio.get_running_loop()
        stop = asyncio.Event()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, stop.set)
        mode = 'register' if args.register else 'publish'
        child = await asyncio.create_subprocess_exec(args.transport, mode, *(args.register or args.publish), str(port))
        exited = asyncio.create_task(child.wait())
        shutdown = asyncio.create_task(stop.wait())
        try:
            print('READY', flush=True)
            await asyncio.wait((exited, shutdown), return_when=asyncio.FIRST_COMPLETED)
            if not stop.is_set():
                raise OSError('veryLink publisher stopped')
        finally:
            shutdown.cancel()
            if child.returncode is None:
                try:
                    child.terminate()
                    await asyncio.wait_for(asyncio.shield(exited), 3)
                except asyncio.TimeoutError:
                    child.kill()
                except ProcessLookupError:
                    pass
            await exited


def issue(args):
    check(LABEL.fullmatch(args.user) and domain(args.sni) and valid_port(args.entry), 'invalid device or ingress')
    check(domain(args.zone) and '.' in args.zone and not args.zone.split('.')[-1].isdigit() and
          args.upstream.strip() and args.upstream not in ('HOME-NAS', 'DIRECT', 'REJECT'), 'invalid zone or upstream')
    check(not any(ord(c) < 32 for c in args.upstream), 'invalid upstream')
    cert = args.cert.read_text().split('-----END CERTIFICATE-----', 1)[0].strip() + '\n-----END CERTIFICATE-----'
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest()
    password = secrets.token_hex(32)
    # Keep credentials in a device-local fragment, never in the upstream subscription.
    fragment = f'''proxies:
  - name: HOME-NAS
    type: socks5
    server: {json.dumps(str(ipaddress.ip_address(args.server)))}
    port: {args.entry}
    dialer-proxy: {json.dumps(args.upstream, ensure_ascii=False)}
    tls: true
    sni: {json.dumps(args.sni)}
    skip-cert-verify: false
    server-cert-fingerprint: "{fingerprint}"
    username: "{args.user}"
    password: "{password}"
    udp: false
rules:
  - DOMAIN-SUFFIX,{args.zone},HOME-NAS
'''
    fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(fragment)
    print('sha256:', hashlib.sha256(password.encode()).hexdigest())


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest='command', required=True)
    run = commands.add_parser('serve')
    run.add_argument('config', type=Path)
    run.add_argument('cert', type=Path)
    run.add_argument('key', type=Path)
    modes = run.add_mutually_exclusive_group()
    for flag in ('--publish', '--register'):
        modes.add_argument(flag, nargs=4, metavar=('NAS_HOME', 'VPS_ID', 'HOST', 'PORT'))
    run.add_argument('--transport', default=str(Path(__file__).resolve().with_name('vlink_home')))
    scan = commands.add_parser('discover')
    scan.add_argument('interface')
    for command in ('add', 'register', 'remove', 'list', 'catalog'):
        sub = commands.add_parser(command)
        sub.add_argument('config', type=Path)
        if command in ('add', 'register', 'remove'):
            sub.add_argument('service')
        if command in ('add', 'register'):
            for key in ('machine', 'interface'):
                sub.add_argument(key)
            if command == 'add':
                sub.add_argument('hostname')
                sub.add_argument('ip')
            sub.add_argument('user')
            sub.add_argument('port', type=int)
            sub.add_argument('--ttl', type=int, default=300)
    new = commands.add_parser('issue', help='write a new private client fragment, print only the token digest')
    for key in ('user', 'zone', 'upstream', 'server', 'sni'):
        new.add_argument(key)
    new.add_argument('entry', type=int)
    new.add_argument('cert', type=Path)
    new.add_argument('output', type=Path)
    args = cli.parse_args()
    try:
        if args.command == 'serve':
            asyncio.run(serve(args))
        elif args.command == 'discover':
            print(json.dumps(discover(args.interface)))
        elif args.command in ('add', 'register', 'remove', 'list', 'catalog'):
            port, routes, users = load(args.config)
            registry = Registry(args.config, routes, users, port)
            if args.command in ('add', 'register'):
                check(1 <= args.ttl <= 86400, 'invalid TTL')
                machines, _ = registry.configured()
                address = resolve_device(machines, args.machine, args.interface,
                                         getattr(args, 'hostname', None), getattr(args, 'ip', None))
                registry.update(args.service, dict(machine=args.machine, ip=address, user=args.user,
                                port=args.port, expires=int(time.time()) + args.ttl))
            elif args.command == 'remove':
                registry.update(args.service, None)
            elif args.command == 'catalog':
                machines, active = registry.configured()
                print(json.dumps(dict(machines=sorted(machines), active=sorted(active))))
            else:
                print(json.dumps(registry.read()))
        else:
            issue(args)
    except (ValueError, KeyError, OSError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        cli.error(str(error))
