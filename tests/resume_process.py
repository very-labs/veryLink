"""Restart a receiver with only its identity, durable prefix and checkpoint."""
import pathlib
import socket
import subprocess
import sys
import tempfile


def run(binary, corrupt):
    with tempfile.TemporaryDirectory(prefix='vl-restore-') as root:
        root = pathlib.Path(root)
        for role in ('rx', 'tx'):
            (root / role).mkdir()
        processes = []

        def start(mode, *args):
            proc = subprocess.Popen([binary, mode, *args], cwd=root,
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            processes.append(proc)
            return proc

        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
                sock.bind(('::1', 0))
                port = str(sock.getsockname()[1])
            first = start('first', port)
            invite = first.stdout.readline()
            if not invite:
                raise RuntimeError('receiver could not start')
            tx = start('reject' if corrupt else 'send', port)
            tx.stdin.write(invite)
            tx.stdin.flush()
            if first.wait(timeout=12) != 42:
                raise RuntimeError('receiver did not exit at the durable checkpoint')
            if (root / 'partial').stat().st_size != 65539 or (root / 'complete').exists():
                raise RuntimeError('incorrect staging before restart')
            # The checkpoint, not the staged file length, defines the offset.
            with (root / 'partial').open('r+b') as partial:
                if corrupt:
                    partial.seek(32769)
                    partial.write(b'\xff')
                partial.seek(0, 2)
                partial.write(b'uncommitted' * 20000)
            second = start('corrupt' if corrupt else 'resume')
            address = second.stdout.readline()
            if not address:
                raise RuntimeError('second receiver could not start')
            tx.stdin.write(address)
            tx.stdin.flush()
            if corrupt:
                if second.wait(timeout=8) or tx.wait(timeout=5) or (root / 'complete').exists():
                    raise RuntimeError('corrupt prefix not rejected')
                print('corrupt persisted prefix rejected before suffix request')
                return
            if tx.wait(timeout=12) or second.wait(timeout=5):
                raise RuntimeError('resume failed')
            data = (root / 'complete').read_bytes()
            if data != bytes((i * 37 + (i >> 8)) & 255 for i in range(262151)):
                raise RuntimeError('final file mismatch')
            print(tx.stdout.read().strip())
        finally:
            for proc in processes:
                if proc.poll() is None:
                    proc.kill()
                proc.wait()
                proc.stdin.close()
                proc.stdout.close()


if __name__ == '__main__':
    run(pathlib.Path(sys.argv[1]).resolve(), '--corrupt' in sys.argv)
