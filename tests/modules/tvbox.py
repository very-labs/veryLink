"""Real NasTV HLS rewriting over a loopback-only veryLink gateway."""
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import subprocess
import sys
import tempfile
import threading
from urllib.parse import parse_qs, urlsplit


MEDIA = '/show/media/list.m3u8?lang=zh&v=2'
SEG = '/show/media/part.m4s?index=1&v=2'
INIT = '/show/init.mp4'
FILES = {
    '/show/master.m3u8': b'#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=900000\nmedia/list.m3u8?lang=zh&v=2\n',
    MEDIA: (b'#EXTM3U\n#EXT-X-MAP:URI="../init.mp4"\n#EXTINF:4,\npart.m4s?index=1&v=2\n'
            b'#EXTINF:4,\npart.m4s?index=1&v=2\n#EXT-X-ENDLIST\n'),
    INIT: bytes(range(256)) * 8,
    SEG: bytes(range(256)) * 1024 + b'final',
    '/show/range.m3u8': b'#EXTM3U\n#EXT-X-BYTERANGE:8192@4096\nmedia/part.m4s?index=1&v=2\n',
}


class Origin(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.server.paths.append(self.path)
        data = FILES[self.path]
        if self.headers.get('X-Test-Hold') == '1':
            self.send_response(200)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data[:16])
            if not self.server.release.wait(8):
                self.server.expired.set()
            return
        if self.headers.get('Range') == 'bytes=4096-12287':
            self.send_response(206)
            self.send_header('Content-Range', f'bytes 4096-12287/{len(data)}')
            data = data[4096:12288]
        else:
            self.send_response(200)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def check(ok):
    if not ok:
        raise AssertionError('NasTV gateway contract failed')


def test(proc, origin):
    port = int(proc.stdout.readline())
    base = f'http://[::1]:{port}'

    def grant(cmd):
        proc.stdin.write(cmd)
        proc.stdin.flush()
        check(proc.stdout.readline() == b'ok\n')

    def fetch(path, partial=False, denied=False):
        # Never follow a redirect or dial a URL from the playlist.
        conn = http.client.HTTPConnection('::1', port, timeout=5)
        try:
            conn.request('GET', path, headers={'Range': 'bytes=4096-12287'} if partial else {})
            response = conn.getresponse()
            check(not denied and response.status == (206 if partial else 200))
            if partial:
                check(response.getheader('Content-Range') == f'bytes 4096-12287/{len(FILES[path])}')
            data = response.read()
            check(data == (FILES[path][4096:12288] if partial else FILES[path]))
            return data
        except (ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected):
            if not denied:
                raise
        finally:
            conn.close()

    def playlist(path):
        raw = fetch(path)
        return json.loads(subprocess.check_output([sys.argv[2], base + path], input=raw, timeout=5))

    fetch(MEDIA, denied=True)
    check(not origin.paths)
    grant(b'+')
    master = playlist('/show/master.m3u8')
    variant = urlsplit(master['rewritten'].splitlines()[-1])
    check(master['master'] and not master['files'] and variant.path == '/p')
    query = parse_qs(variant.query, strict_parsing=True)
    check(query == {'u': [base + MEDIA], 'l': ['test']})
    media = playlist(query['u'][0][len(base):])
    check(media['segments'] == [base + SEG] * 2 and not media['master'])
    check(media['files'] == [[base + INIT, 'map0.mp4'], [base + SEG, '0.m4s']])
    check('/s/test/0.m4s' in media['rewritten'] and '/s/test/1.m4s' in media['rewritten'])
    for url, _ in media['files']:
        fetch(url[len(base):])
    ranged = playlist('/show/range.m3u8')
    check(not ranged['rewritten'] and not ranged['files'] and base + SEG in ranged['absolute'])
    # Wait for 16 in-flight bytes, then revoke while the origin is still open.
    active = http.client.HTTPConnection('::1', port, timeout=5)
    try:
        active.request('GET', SEG, headers={'X-Test-Hold': '1'})
        with active.getresponse() as response:
            check(response.status == 200 and response.read(16) == FILES[SEG][:16])
            count = len(origin.paths)
            grant(b'-')
            try:
                check(response.read(1) == b'')
            except ConnectionResetError:
                pass
            check(not origin.expired.is_set())
    finally:
        origin.release.set()
        active.close()
    fetch(SEG, denied=True)
    check(len(origin.paths) == count)
    grant(b'+')
    fetch(SEG, partial=True)
    check(origin.paths == ['/show/master.m3u8', MEDIA, INIT, SEG, '/show/range.m3u8', SEG, SEG])
    proc.stdin.write(b'q')
    proc.stdin.flush()
    check(proc.wait(timeout=5) == 0)


with ThreadingHTTPServer(('127.0.0.1', 0), Origin) as origin, tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
    origin.paths = []
    origin.release = threading.Event()
    origin.expired = threading.Event()
    thread = threading.Thread(target=origin.serve_forever, args=(0.02,), daemon=True)
    thread.start()
    with subprocess.Popen([sys.argv[1], a, b, str(origin.server_port)], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        try:
            test(child, origin)
        finally:
            if child.poll() is None:
                child.kill()
            origin.shutdown()
            thread.join()
print('NasTV HLS: grant, playlists, init, 262149-byte segment, revoke, regrant and HTTP 206 passed')
