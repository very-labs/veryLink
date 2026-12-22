#!/usr/bin/env python3
import os, socket, subprocess, sys, time


def wait_ready(p):
    line = p.stdout.readline().decode().strip()
    if not line.startswith('READY '):
        raise RuntimeError(f'bad readiness: {line!r}')
    return int(line.split()[1])


def main():
    if len(sys.argv) != 2:
        raise SystemExit('usage: mesh_udp_bridge.py path-to-vlink-mesh')
    mesh = sys.argv[1]
    echo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    echo.bind(('127.0.0.1', 0))
    echo.settimeout(3)
    echo_port = echo.getsockname()[1]
    a_port = 0
    b_port = 0
    # Reserve two fixed local bridge ports, then let mesh bind them.
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.bind(('127.0.0.1', 0)); a_port = probe.getsockname()[1]; probe.close()
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.bind(('127.0.0.1', 0)); b_port = probe.getsockname()[1]; probe.close()
    a = b = None
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client.bind(('127.0.0.1', 0)); client.settimeout(4)
    try:
        common = [mesh, '0', '--udp-allow', str(echo_port)]
        b = subprocess.Popen(common + ['--udp-bridge', f'{b_port}:{echo_port}', '--udp-peer', f'127.0.0.1:{a_port}'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        # Mesh prints a SOCKS READY line; bridge sockets are configured before it.
        wait_ready(b)
        a = subprocess.Popen(common + ['--udp-bridge', f'{a_port}:{echo_port}', '--udp-peer', f'127.0.0.1:{b_port}'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        wait_ready(a)
        for payload in (b'cross-process-udp-bridge', bytes([0x5a]) * 1400):
            client.sendto(payload, ('127.0.0.1', a_port))
            got, source = echo.recvfrom(2048)
            if got != payload:
                raise RuntimeError(f'echo server got len={len(got)} expected={len(payload)}')
            echo.sendto(got, source)
            reply, _ = client.recvfrom(2048)
            if reply != payload:
                raise RuntimeError(f'client got len={len(reply)} expected={len(payload)}')
        print('cross-process UDP bridge passed')
    finally:
        client.close(); echo.close()
        for p in (a, b):
            if p is not None:
                p.terminate()
                try: p.wait(timeout=2)
                except subprocess.TimeoutExpired: p.kill(); p.wait()


if __name__ == '__main__':
    main()
