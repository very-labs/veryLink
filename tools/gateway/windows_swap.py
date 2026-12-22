"""Windows CPython 3.10+ stable TCP front end for managed veryLink home relays."""
import argparse
import json
from pathlib import Path
import queue
import socket
import subprocess
import sys
import threading

LOCAL = '127.0.0.1'


def listener(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if sys.platform == 'win32':
            s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        s.bind((host, port))
        s.listen(128)
        return s
    except BaseException:
        s.close()
        raise


def pump(src, dst):
    try:
        while block := src.recv(65536):
            dst.sendall(block)
        dst.shutdown(socket.SHUT_WR)
    except OSError:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class Worker:
    def __init__(self, binary, args):
        # Pick distinct private ports. A lost bind race is a failed launch,
        # never a reason to change the active route before MANAGED arrives.
        with listener(LOCAL, 0) as a, listener(LOCAL, 0) as b:
            self.carrier, self.entry = a.getsockname()[1], b.getsockname()[1]
        self.events = queue.Queue()
        self.entries = 0
        self.retiring = False
        self.online = threading.Event()
        self.proc = subprocess.Popen([
            str(Path(binary).resolve(strict=True)), args.home, str(self.carrier),
            '--gateway', args.nas, str(self.entry), str(args.ttl), '--managed-gateway'
        ], stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        threading.Thread(target=self.collect, daemon=True).start()
        try:
            self.expect(f'READY {self.carrier}', 5)
            self.expect(f'MANAGED 1 {self.entry}', 5)
        except BaseException:
            # No route ever pointed to this process.
            if self.proc.poll() is None:
                self.proc.terminate()
            self.proc.wait(timeout=5)
            raise

    def collect(self):
        with self.proc.stdout as output:
            for line in output:
                event = line.decode('ascii', errors='replace').strip()
                if event == 'ONLINE':
                    self.online.set()
                else:
                    self.events.put(event)
        self.online.set()  # wake a pending upgrade to report early exit
        self.events.put('EXIT')

    def expect(self, event, timeout):
        try:
            actual = self.events.get(timeout=timeout)
        except queue.Empty:
            raise TimeoutError(f'timeout waiting for {event}') from None
        if actual != event:
            raise RuntimeError(f'expected {event}, received {actual}')

    def command(self, op):
        if self.proc.poll() is not None or self.proc.stdin.write(op) != 1:
            raise RuntimeError('worker unavailable')

    def drain(self):
        try:
            self.command(b'D')
        except (OSError, RuntimeError):
            pass
        finally:
            self.proc.stdin.close()  # EOF also requests drain


class Gateway:
    def __init__(self, args):
        self.args = args
        self.lock = threading.Lock()
        self.closing = False
        self.retired = None
        self.sockets = []
        self.capacity = [threading.BoundedSemaphore(64), threading.BoundedSemaphore(256)]
        try:
            self.sockets.append(listener(args.bind, args.carrier))
            self.sockets.append(listener(LOCAL, args.entry))
            self.active = self.carrier = Worker(args.binary, args)
        except BaseException:
            for s in self.sockets:
                s.close()
            raise
        for index, sock in enumerate(self.sockets):
            threading.Thread(target=self.accept, args=(sock, index), daemon=True).start()

    def accept(self, server, index):
        limit = self.capacity[index]
        while True:
            try:
                client, _ = server.accept()
            except OSError:
                return
            if not limit.acquire(blocking=False):
                client.close()
                continue
            try:
                threading.Thread(target=self.bridge, args=(client, index, limit), daemon=True).start()
            except RuntimeError:
                client.close()
                limit.release()

    def bridge(self, client, index, limit):
        pinned = None
        try:
            with client:
                # Route selection and private connect are atomic with respect to
                # cutover. The actual byte pumps never consult the route again.
                with self.lock:
                    worker = self.active if index else self.carrier
                    if self.closing or worker.proc.poll() is not None:
                        return
                    port = worker.entry if index else worker.carrier
                    peer = socket.create_connection((LOCAL, port), timeout=1)
                    if index:
                        pinned = worker
                        worker.entries += 1
                with peer:
                    peer.settimeout(None)
                    reverse = threading.Thread(target=pump, args=(peer, client), daemon=True)
                    reverse.start()
                    pump(client, peer)
                    reverse.join()
        except OSError:
            pass
        finally:
            if pinned:
                with self.lock:
                    pinned.entries -= 1
                    if pinned.retiring and not pinned.entries:
                        pinned.drain()
            limit.release()

    def retire(self, worker):
        # Include connects still queued in the OS backlog, not just streams
        # already counted by the relay. Never wait on the always-on NAS carrier.
        with self.lock:
            worker.retiring = True
            if not worker.entries:
                worker.drain()

    def upgrade(self, binary, probe):
        if self.retired and self.retired.proc.poll() is None:
            raise RuntimeError('previous worker still draining')
        old = self.active
        probe = str(Path(probe).resolve(strict=True))
        new = Worker(binary, self.args)
        try:
            with self.lock:
                self.carrier = new
            old.command(b'P')
            if not new.online.wait(15) or new.proc.poll() is not None:
                raise RuntimeError('candidate registration failed')
            # Probe the new worker directly, not the public port still serving old.
            for port in (new.entry, self.args.entry):
                subprocess.run([sys.executable, probe, str(port)], timeout=8, check=True,
                               stdin=subprocess.DEVNULL, stdout=sys.stderr)
                with self.lock:
                    if new.proc.poll() is not None or old.proc.poll() is not None:
                        raise RuntimeError('worker exited during prepare')
                    self.active = new
        except BaseException:
            with self.lock:
                self.carrier = self.active = old
            self.retired = new
            self.retire(new)
            raise
        self.retired = old
        self.retire(old)

    def close(self):
        with self.lock:
            self.closing = True
        for sock in self.sockets:
            sock.close()
        self.retire(self.active)
        for worker in (self.active, self.retired):
            if worker:
                worker.proc.wait()  # no time limit on existing business streams


def report(gateway, result, **extra):
    old = gateway.retired
    draining = old.proc.pid if old and old.proc.poll() is None else None
    print(json.dumps(dict(result=result, active=gateway.active.proc.pid,
                          draining=draining, **extra)), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('home', help='Windows identity directory (absolute or relative)')
    parser.add_argument('nas')
    parser.add_argument('carrier', type=int)
    parser.add_argument('entry', type=int)
    parser.add_argument('--ttl', type=int, default=60)
    parser.add_argument('--bind', default=LOCAL)
    args = parser.parse_args()
    if not (0 < args.carrier <= 65535 and 0 < args.entry <= 65535 and args.carrier != args.entry):
        parser.error('two distinct TCP ports required')
    gateway = Gateway(args)
    try:
        report(gateway, 'READY')
        for line in sys.stdin:
            try:
                cmd = json.loads(line)
                if cmd == 'stop':
                    break
                if cmd == 'status':
                    report(gateway, 'RUNNING' if gateway.active.proc.poll() is None else 'EXITED')
                else:
                    gateway.upgrade(cmd['binary'], cmd['probe'])
                    report(gateway, 'COMMITTED')
            except Exception as exc:
                report(gateway, 'ERROR', message=str(exc))
    finally:
        gateway.close()


if __name__ == '__main__':
    main()
