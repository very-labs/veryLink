#!/usr/bin/env python3
"""Loopback-only UI for a dedicated, pre-paired vlinkd administrator (Python 3.9+)."""
import argparse
import base64
import contextlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import signal
import subprocess
import threading
import time


KEY = re.compile(r'[0-9a-f]{64}')
LABEL = r'[a-z0-9](?:[a-z0-9-]{0,29}[a-z0-9])?'
SERVICE = re.compile('/'.join([LABEL] * 3))
COMMANDS = {'LIST': ('n',), 'STATUS': ('service',), 'GRANTS': ('service', 'n'),
            'INVITE': ('service',), 'CANCEL': ('service',),
            'REVOKE': ('service', 'key'), 'REVOKE_DEVICE': ('key',)}


def key(value):
    return isinstance(value, str) and KEY.fullmatch(value) and value != '0' * 64


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('duplicate key')
    return obj


def command(raw):
    req = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
    if not isinstance(req, dict) or not isinstance(req.get('op'), str):
        raise ValueError('invalid operation')
    op = req['op']
    fields = COMMANDS.get(op)
    if not fields or set(req) != {'op', *fields}:
        raise ValueError('invalid fields')
    if 'key' in req and not key(req['key']):
        raise ValueError('invalid key')
    if 'service' in req and not (isinstance(req['service'], str) and SERVICE.fullmatch(req['service'])):
        raise ValueError('invalid service')
    if 'n' in req and not (type(req['n']) is int and 1 <= req['n'] <= (65 if op == 'LIST' else 99999)):
        raise ValueError('invalid index')
    return [op] + [str(req[name]) for name in fields]


def render_qr(payload):
    # Render locally, without Pillow or remote QR/analytics providers.
    try:
        import qrcode
        from qrcode.image.svg import SvgPathImage
    except ImportError:
        return None
    out = io.BytesIO()
    try:
        qrcode.make(payload, image_factory=SvgPathImage).save(out)
    except Exception:
        # The invitation already exists. Do not retry it for an optional image.
        return None
    return 'data:image/svg+xml;base64,' + base64.b64encode(out.getvalue()).decode('ascii')


def parse_reply(args, parts, line):
    op = parts[0]
    status, *fields = line.split(' ')
    reply = {'status': status, 'fields': fields}
    if not fields and (status in ('BUSY', 'DENIED') or
                       (status == 'END' and op in ('LIST', 'GRANTS'))):
        return reply
    if status != 'OK':
        raise ValueError('unexpected status')
    if op == 'LIST':
        valid = len(fields) == 2 and SERVICE.fullmatch(fields[0]) and key(fields[1])
    elif op == 'STATUS':
        valid = (len(fields) in (2, 3) and key(fields[0]) and fields[1].isdigit() and
                 int(fields[1]) <= 86400000 and (len(fields) == 2 or fields[2] in ('ACTIVE', 'PAUSED')))
    elif op == 'GRANTS':
        valid = len(fields) == 2 and all(map(key, fields))
    elif op == 'INVITE':
        if len(fields) != 4:
            raise ValueError('invalid invite')
        ticket, ttl, port, pair = fields
        valid = (KEY.fullmatch(ticket) and ttl.isdigit() and 0 < int(ttl) <= 120 and
                 port == str(args.port) and re.fullmatch('[!-~]{1,800}', pair))
        if valid:
            payload = json.dumps({'v': 1, 'gateway': args.gateway, 'service': parts[1], 'host': args.host,
                                  'port': args.port, 'ticket': ticket, 'pair': pair}, separators=(',', ':'))
            reply.update(fields=[], ttl=int(ttl), payload=payload, qr=render_qr(payload))
    else:
        valid = not fields
    if not valid:
        raise ValueError('unexpected reply')
    return reply


class Client:
    """One long-lived CLI; always discard a potentially desynchronized pipe."""
    def __init__(self, args):
        self.args = args
        self.lock = threading.Lock()
        self.proc = None
        self.stopped = False

    def _discard(self):
        p, self.proc = self.proc, None
        if p is None:
            return
        p.stdin.close()
        try:
            p.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
        p.stdout.close()

    def close(self):
        with self.lock:
            self.stopped = True
            self._discard()

    def _line(self):
        with selectors.DefaultSelector() as sel:
            sel.register(self.proc.stdout, selectors.EVENT_READ)
            end = time.monotonic() + 15
            line = bytearray()
            while len(line) < 2048:
                left = end - time.monotonic()
                if left <= 0 or not sel.select(left):
                    raise TimeoutError()
                chunk = os.read(self.proc.stdout.fileno(), 2048 - len(line))
                if not chunk:
                    raise BrokenPipeError()
                line.extend(chunk)
                if b'\n' in chunk:
                    if not line.endswith(b'\n') or not re.fullmatch(rb'[ -~]+', line[:-1]):
                        raise ValueError('invalid framing')
                    return line[:-1].decode('ascii')
            raise ValueError('line too long')

    def run(self, parts):
        if not self.lock.acquire(timeout=3):
            return {'status': 'BUSY', 'fields': []}
        try:
            if self.stopped:
                raise OSError('closed')
            if self.proc is not None and self.proc.poll() is not None:
                self._discard()
            if self.proc is None:
                a = self.args
                self.proc = subprocess.Popen([a.client, a.home, a.host, str(a.port), a.gateway],
                                             stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                             stderr=subprocess.DEVNULL, bufsize=0)
                if self._line() != 'READY':
                    raise ValueError('gateway not ready')
            data = (' '.join(parts) + '\n').encode('ascii')
            if self.proc.stdin.write(data) != len(data):
                raise BrokenPipeError()
            return parse_reply(self.args, parts, self._line())
        except (OSError, ValueError, subprocess.SubprocessError):
            self._discard()
            raise
        finally:
            self.lock.release()


class Server(ThreadingHTTPServer):
    request_queue_size = 16

    def __init__(self, args, secret):
        super().__init__(('127.0.0.1', args.listen), Handler)
        self.host = '127.0.0.1:' + str(self.server_port)
        self.auth = ('Bearer ' + secret).encode('ascii')
        self.client = Client(args)
        self.slots = threading.BoundedSemaphore(16)

    def process_request(self, request, client_address):
        if self.slots.acquire(blocking=False):
            request.settimeout(8)
            super().process_request(request, client_address)
        else:
            self.shutdown_request(request)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        # Never echo client input, child output, addresses or traceback data.
        pass


class Handler(BaseHTTPRequestHandler):
    server_version = ''
    sys_version = ''

    def version_string(self):
        return ''

    def send_response(self, code, message=None):
        self.log_request(code)
        self.send_response_only(code, message)
        self.send_header('Date', self.date_time_string())
    def log_message(self, *args):
        pass

    def send_error(self, code, message=None, explain=None):
        self.respond(code)

    def respond(self, code, obj=None, nonce=None):
        self.close_connection = True
        if nonce:
            body = PAGE.replace('NONCE_VALUE', nonce).encode('utf-8')
            mime = 'text/html; charset=utf-8'
        else:
            body = json.dumps(obj or {'status': 'ERROR'}, separators=(',', ':')).encode('utf-8')
            mime = 'application/json; charset=utf-8'
        self.send_response_only(code)
        self.send_header('Connection', 'close')
        self.send_header('Content-Type', mime)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        # Keep same-origin POST Origin intact; never send a cross-site referrer.
        self.send_header('Referrer-Policy', 'same-origin')
        self.send_header('Cross-Origin-Resource-Policy', 'same-origin')
        self.send_header('Cross-Origin-Opener-Policy', 'same-origin')
        policy = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        if nonce:
            policy += (f"; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                       "img-src data:; connect-src 'self'")
        self.send_header('Content-Security-Policy', policy)
        self.end_headers()
        self.wfile.write(body)

    def one(self, name, value):
        return self.headers.get_all(name) == [value]

    def do_GET(self):
        if not self.one('Host', self.server.host):
            return self.respond(403)
        if self.path != '/':
            return self.respond(404)
        self.respond(200, nonce=secrets.token_urlsafe(24))

    def do_POST(self):
        if (not self.one('Host', self.server.host) or
                not self.one('Origin', 'http://' + self.server.host)):
            return self.respond(403)
        if self.path != '/api':
            return self.respond(404)
        auth = self.headers.get_all('Authorization', [])
        if len(auth) != 1 or not hmac.compare_digest(auth[0].encode('latin1'), self.server.auth):
            return self.respond(401)
        if not self.one('Content-Type', 'application/json'):
            return self.respond(415)
        sizes = self.headers.get_all('Content-Length', [])
        if ('Transfer-Encoding' in self.headers or len(sizes) != 1 or
                not re.fullmatch('[0-9]{1,4}', sizes[0]) or not 0 < int(sizes[0]) <= 1024):
            return self.respond(400)
        try:
            raw = self.rfile.read(int(sizes[0]))
            if len(raw) != int(sizes[0]):
                raise ValueError('short body')
            parts = command(raw)
        except (ValueError, RecursionError, OSError):
            return self.respond(400)
        try:
            reply = self.server.client.run(parts)
        except (OSError, ValueError, subprocess.SubprocessError):
            return self.respond(502)
        self.respond(200, reply)


@contextlib.contextmanager
def password_file(path):
    secret = secrets.token_urlsafe(32)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w', encoding='ascii') as out:
        try:
            os.fchmod(fd, 0o600)
            out.write(secret + '\n')
            out.flush()
            yield secret
        finally:
            with contextlib.suppress(FileNotFoundError):
                if os.path.samestat(os.fstat(fd), path.lstat()):
                    path.unlink()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--client', type=Path, required=True)
    p.add_argument('--home', type=Path, required=True)
    p.add_argument('--gateway', required=True)
    p.add_argument('--host', required=True)
    p.add_argument('--port', required=True, type=int)
    p.add_argument('--listen', required=True, type=int)
    p.add_argument('--secret-file', required=True, type=Path)
    args = p.parse_args()
    try:
        ip = ipaddress.IPv4Address(args.host)
    except ValueError:
        p.error('expected a private IPv4 address')
    if str(ip) != args.host or not any(ip in ipaddress.ip_network(net) for net in
            ('127.0.0.1/32', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')):
        p.error('expected a private IPv4 address')
    if not key(args.gateway) or not 0 < args.port < 65536 or not 0 <= args.listen < 65536:
        p.error('invalid gateway or port')
    args.client = args.client.resolve()
    if not args.client.is_file() or not os.access(args.client, os.X_OK) or not args.home.is_dir():
        p.error('check client executable and admin home')
    def stop(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, stop)
    try:
        with password_file(args.secret_file) as secret, Server(args, secret) as server:
            try:
                print('READY', server.server_port, flush=True)
                server.serve_forever(poll_interval=0.25)
            finally:
                server.client.close()
    except FileExistsError:
        p.error('choose a new secret file; existing files are not reused')
    except OSError:
        p.error('cannot start console; check private directory and loopback port')
    except KeyboardInterrupt:
        pass


PAGE = r'''<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>veryLink · 家庭网关</title>
<style nonce="NONCE_VALUE">
*{box-sizing:border-box} [hidden]{display:none!important}
body{margin:0;background:#f2f5f7;color:#192e39;font:15px/1.6 system-ui,"PingFang SC",sans-serif}
main,header{max-width:1050px;margin:auto;padding:24px} header,.bar,.actions{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}
header{border-bottom:1px solid #d6e0e3}header strong{font-size:20px;letter-spacing:-.6px}header small{font:13px monospace;color:#526773}
h1,h2,p{margin:0 0 12px}h1{font-size:26px}h2{font-size:18px}p,small{color:#526773}
section{background:white;border:1px solid #dae2e6;border-radius:16px;padding:24px;margin-bottom:18px;box-shadow:0 4px 16px #19343d05;min-width:0}
button,input,textarea{font:inherit;padding:9px 14px;border:1px solid #cddadd;border-radius:9px;max-width:100%}
button{cursor:pointer;background:white;color:#1d4a53;font-weight:600}button:hover{background:#edf5f5}button:disabled{opacity:.56;cursor:wait}
button.primary{color:#fff;background:#00695f;border-color:#00695f}button.primary:hover{background:#00594e}
button.danger{color:#a23b29;background:#fff8f6;border-color:#ecd7d1}button.danger:hover{background:#ffede9}
:focus-visible{outline:3px solid #89dcd3;outline-offset:2px}
#login{max-width:430px;margin:8vh auto}#login input,#login button,textarea{display:block;width:100%;margin:12px 0}
.tag{font-size:12px;color:#116b5d;background:#def5ed;padding:4px 9px;border-radius:20px}
.cols{display:grid;grid-template-columns:minmax(230px,1fr) minmax(0,2fr);gap:18px}
.service{text-align:left;width:100%;margin-top:8px;overflow-wrap:anywhere}.service[aria-current=true]{background:#e0f3f0;border-color:#38968b;color:#005f56}
.actions{justify-content:flex-start;margin:14px 0}code,textarea{font:13px/1.6 ui-monospace,monospace;overflow-wrap:anywhere}
code{display:block;color:#38515f}#subject{overflow-wrap:anywhere}#notice:not(:empty){margin:0 0 16px;padding:12px 15px;border-radius:10px;color:#704617;background:#fff0d7}
.entry{border-top:1px solid #e1e9ec;padding:13px 0}.entry button{font-size:13px}.entry:last-child{padding-bottom:0}
#invitation{border-radius:12px;padding:18px;background:#eef7f5;margin:16px 0}#image{display:block;width:min(100%,350px);height:auto;margin:12px auto;background:white}
textarea{resize:vertical}#view input{width:100%}#detail{align-self:start}#status{color:#00695f}#empty{margin-top:20px}
@media(max-width:680px){.cols{display:block}main,header{padding:16px}section{padding:17px}#login{margin-top:24px}button{font-size:14px}}
</style></head><body>
<header><strong>veryLink <small>/ vlinkd</small></strong><div class="bar"><span class="tag">仅限本机</span><button id="logout" hidden>锁定</button></div></header>
<main><div id="notice" role="status" aria-live="polite"></div>
<section id="login"><h1>家庭网关</h1><p>输入本次启动生成的管理口令。口令仅保留在当前页面内存中。</p>
<label for="pass">管理口令</label><input type="password" id="pass" spellcheck="false" autocomplete="off" autocapitalize="off" maxlength="64">
<button class="primary" id="unlock">进入管理页</button><small>SSH 转发时，本机和远端端口须一致。</small></section>
<div id="view" hidden><div class="bar"><h1>服务与授权</h1><button id="refresh">刷新目录</button></div>
<div class="cols"><section><h2>在线服务</h2><p>仅显示当前已发布的服务。</p><div id="services"></div></section>
<section id="detail"><p id="empty">暂时没有在线服务。</p><div id="active" hidden>
<div class="bar"><h2 id="subject"></h2><small id="status"></small></div><small>发布者公钥</small><code id="publisher"></code>
<div class="actions"><button class="primary" id="invite">生成一次性邀请</button><button id="cancel">取消待用邀请</button></div>
<div id="invitation" hidden><div class="bar"><b>仅向可信设备展示</b><span id="timer"></span></div>
<p>用已集成 veryPass 的 Pocket 扫码。仅限内网；配对文本含一次性凭据，请勿转发或截图。</p>
<img id="image" alt="本地生成的配对二维码" hidden><textarea id="payload" rows="4" readonly spellcheck="false" aria-label="配对文本"></textarea>
<div class="actions"><button id="copy">复制配对文本</button><button id="hide">仅隐藏</button></div></div>
<h2>已授权主体</h2><div id="grants"></div><button id="more" hidden>加载更多</button></div></section></div>
<section><h2>撤销整台设备</h2><p>撤销该设备在此网关的全部消费权限和子应用授权，并取消待用邀请。不会删除业务登录。</p>
<label for="key">设备公钥</label><input id="key" maxlength="64" spellcheck="false" autocomplete="off" placeholder="64 位小写十六进制公钥">
<div class="actions"><button id="revokeDevice" class="danger">撤销设备授权</button></div></section></div></main>
<script nonce="NONCE_VALUE">
'use strict';
const by = id => document.getElementById(id);
let secret = '', selected = '', busy = false, timer, page = 1, epoch = 0;
function hideInvite(){
  clearInterval(timer); by('invitation').hidden = true; by('image').hidden = true;
  by('image').removeAttribute('src'); by('payload').value = '';
}
function lock(){
  epoch++; secret = selected = ''; hideInvite();
  for(const id of ['pass','key']) by(id).value = '';
  for(const id of ['services','grants','subject','publisher','status','notice']) by(id).replaceChildren();
  by('login').hidden = false; by('view').hidden = by('logout').hidden = true;
}
async function api(op, params={}){
  const generation = epoch;
  const res = await fetch('/api',{method:'POST',credentials:'omit',cache:'no-store',redirect:'error',
    headers:{'Content-Type':'application/json', Authorization:'Bearer '+secret},body:JSON.stringify({op,...params})});
  const obj = await res.json();
  if(epoch !== generation) throw new Error('已锁定');
  if(res.status === 401){lock(); throw new Error('管理口令无效。');}
  if(!res.ok) throw new Error('连接异常，操作结果未知。请刷新核实，勿重复提交。');
  if(obj.status==='BUSY') throw new Error('网关忙或已有邀请待使用，请稍后再试。');
  if(obj.status==='DENIED') throw new Error('没有权限或服务已下线，请刷新。');
  return obj;
}
async function run(action){
  if(busy) return;
  busy=true; by('notice').textContent='';
  document.querySelectorAll('button:not(#logout)').forEach(b=>b.disabled=true);
  try{await action();}catch(e){by('notice').textContent=e instanceof TypeError ? '连接中断，请核实操作结果。' : e.message;}
  finally{busy=false;document.querySelectorAll('button').forEach(b=>b.disabled=false);}
}
function element(tag,text){const el=document.createElement(tag);el.textContent=text;return el;}
async function grants(){
  by('more').hidden=true;
  if(page===1) by('grants').replaceChildren();
  for(let i=0;i<20;i++){
    const g=await api('GRANTS',{service:selected,n:page});
    if(g.status==='END'){
      if(page===1) by('grants').append(element('p','此服务暂无授权。'));
      return;
    }
    const [device,key]=g.fields, row=element('div',''); row.className='entry';
    row.append(element('small',device===key?'设备':'应用'),element('code',key));
    if(device!==key) row.append(element('small','所属设备'),element('code',device));
    const btn=element('button','撤销本服务权限'); btn.className='danger';
    btn.onclick=()=>run(async()=>{
      if(!confirm(`从 ${selected} 撤销该主体和关联子授权？\n${key}`)) return;
      hideInvite();await api('REVOKE',{service:selected,key});page=1;await grants();
      by('notice').textContent='撤销请求已处理。';
    });
    row.append(btn);by('grants').append(row);page++;
  }
  by('more').hidden=false;
}
async function select(service){
  hideInvite(); selected=service; by('active').hidden=true; by('empty').hidden=!!service;
  for(const b of by('services').children) b.setAttribute('aria-current',String(b.textContent===service));
  if(!service) return;
  const [publisher,ms]=(await api('STATUS',{service})).fields;
  by('subject').textContent=service; by('publisher').textContent=publisher;
  by('status').textContent=`查询时剩余租期 ${Math.ceil(Number(ms)/1000)} 秒`;
  by('active').hidden=false;page=1;await grants();
}
async function refresh(){
  hideInvite();const names=new Set();
  for(let n=1;n<=65;n++){
    const r=await api('LIST',{n}); if(r.status==='END') break;names.add(r.fields[0]);
  }
  by('login').hidden=true; by('view').hidden=by('logout').hidden=false; by('services').replaceChildren();
  for(const name of names){
    const button=element('button',name);button.className='service';button.onclick=()=>run(()=>select(name));
    by('services').append(button);
  }
  await select(names.has(selected)?selected:names.values().next().value||'');
}
by('unlock').onclick=()=>run(async()=>{secret=by('pass').value.trim();by('pass').value='';await refresh();});
by('pass').onkeydown=e=>{if(e.key==='Enter')by('unlock').click();};
by('logout').onclick=lock; window.addEventListener('pagehide',lock);
by('refresh').onclick=()=>run(refresh); by('more').onclick=()=>run(grants);
by('invite').onclick=()=>run(async()=>{
  hideInvite(); const start=Date.now(), r=await api('INVITE',{service:selected});
  by('invitation').hidden=false; by('payload').value=r.payload;
  if(r.qr){by('image').src=r.qr;by('image').hidden=false;}
  const tick=()=>{const left=Math.ceil(r.ttl-(Date.now()-start)/1000);
    if(left<=0){hideInvite();return;} by('timer').textContent=`约 ${left} 秒后失效`;};
  timer=setInterval(tick,1000);tick();
});
by('hide').onclick=hideInvite;
by('copy').onclick=async()=>{
  try{await navigator.clipboard.writeText(by('payload').value);by('notice').textContent='已复制，请使用后及时清空剪贴板。';}
  catch{by('payload').select();by('notice').textContent='请手动复制选中的配对文本。';}
};
by('cancel').onclick=()=>run(async()=>{
  if(!confirm(`取消 ${selected} 当前待用的邀请？`)) return;
  hideInvite();await api('CANCEL',{service:selected});by('notice').textContent='取消请求已处理。';
});
by('revokeDevice').onclick=()=>run(async()=>{
  const key=by('key').value.trim();
  if(!/^[a-f0-9]{64}$/.test(key)||/^0+$/.test(key)) throw new Error('请检查设备公钥。');
  if(!confirm(`确认撤销此设备的全部消费授权和关联子授权？\n${key}`)) return;
  hideInvite();await api('REVOKE_DEVICE',{key});by('key').value='';await refresh();
  by('notice').textContent='设备撤销请求已处理。';
});
</script></body></html>'''

if __name__ == '__main__':
    main()
