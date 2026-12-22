#!/usr/bin/env python3
"""Loopback-only Streamable HTTP MCP server for vlinkd gateway management (Python 3.9+, stdlib only).

Hardened against CSRF, DNS rebinding, Slowloris DoS, and malformed JSON-RPC requests:
- Strict Host header allowlist (127.0.0.1:<port> / [::1]:<port>)
- Rejects any browser Origin header (MCP clients are non-browser)
- Requires Content-Type: application/json
- Optional Bearer token file (--token-file) checked with hmac.compare_digest
- Bounded concurrency (16 threads) + per-request socket timeout (8s)
- Supports both IPv4 (127.0.0.1) and IPv6 (::1) loopback bind
"""
import argparse
import hmac
import ipaddress
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import signal
import socket
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import console as vconsole  # noqa: E402

PROTOCOL_VERSION = "2025-03-26"

TOOLS = [
    {
        "name": "vlink_list_services",
        "description": "List all online services currently published on the local vlinkd gateway.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "vlink_service_status",
        "description": "Get publisher public key and remaining lease TTL (ms) for one published vlinkd service.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "service": {"type": "string", "description": "Three-segment service name, e.g. home/nas/nastv"},
            },
            "required": ["service"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vlink_list_grants",
        "description": "List all paired device public keys currently granted access to a vlinkd service.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "service": {"type": "string", "description": "Three-segment service name, e.g. home/nas/nastv"},
            },
            "required": ["service"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vlink_issue_invite",
        "description": "Issue a one-time short-TTL (<=120s) invitation payload for pairing a client app (e.g. NasTV / Pocket) to a vlinkd service.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "service": {"type": "string", "description": "Three-segment service name, e.g. home/nas/nastv"},
            },
            "required": ["service"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vlink_cancel_invite",
        "description": "Cancel any pending unused invitation for a vlinkd service.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "service": {"type": "string", "description": "Three-segment service name"},
            },
            "required": ["service"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vlink_revoke",
        "description": "Revoke a paired device key from one service (when service is provided) or from all services on this gateway (when service is omitted).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "key": {"type": "string", "description": "64-hex-char device public key"},
                "service": {"type": "string", "description": "Optional three-segment service name; omit to revoke device from all services"},
            },
            "required": ["key"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vlink_relay_health",
        "description": "Probe configured vlink-relay endpoints (e.g. primary and backup dual-stack relays) and return live reachability, TCP RTT, and recommended primary relay.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "vlink_gateway_profile",
        "description": "Return the unified gateway profile (gateway_id, LAN endpoint, and registered remote relay endpoints) for syncing to mobile clients so they can reconnect away from home.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
]


def _check_service(name):
    if not isinstance(name, str) or not vconsole.SERVICE.fullmatch(name):
        raise ValueError("invalid service name (expected a/b/c)")
    return name


def _check_key(k):
    if not vconsole.key(k):
        raise ValueError("invalid 64-hex device public key")
    return k


def probe_relays(relays):
    results = []
    best = None
    for name, host, port in relays:
        t0 = time.monotonic()
        ok = False
        err = ""
        try:
            with socket.create_connection((host, port), timeout=2.0):
                ok = True
        except OSError as e:
            err = str(e)
        rtt_ms = round((time.monotonic() - t0) * 1000.0, 2)
        item = {"name": name, "host": host, "port": port, "reachable": ok, "rtt_ms": rtt_ms if ok else None}
        if err:
            item["error"] = err
        results.append(item)
        if ok and (best is None or rtt_ms < best["rtt_ms"]):
            best = item
    return {
        "status": "OK",
        "healthy_count": sum(1 for r in results if r["reachable"]),
        "total": len(results),
        "recommended": best["name"] if best else None,
        "relays": results,
    }


def run_tool(client, relays, profile_obj, name, args):
    if not isinstance(args, dict):
        raise ValueError("arguments must be a JSON object")
    if name == "vlink_list_services":
        services = []
        seen = set()
        for idx in range(1, 66):
            r = client.run(["LIST", str(idx)])
            if r["status"] == "END":
                break
            if r["status"] != "OK":
                return r
            svc, pub = r["fields"]
            if svc not in seen:
                seen.add(svc)
                services.append({"service": svc, "publisher": pub})
        return {"status": "OK", "services": services}

    if name == "vlink_service_status":
        svc = _check_service(args.get("service"))
        r = client.run(["STATUS", svc])
        if r["status"] != "OK":
            return r
        pub, ttl_ms = r["fields"][0], r["fields"][1]
        paused = len(r["fields"]) >= 3 and r["fields"][2] == "PAUSED"
        return {"status": "OK", "service": svc, "publisher": pub, "lease_remaining_ms": int(ttl_ms), "is_paused": paused}

    if name == "vlink_list_grants":
        svc = _check_service(args.get("service"))
        grants = []
        for idx in range(1, 1000):
            r = client.run(["GRANTS", svc, str(idx)])
            if r["status"] == "END":
                break
            if r["status"] != "OK":
                return r
            dev, grantor = r["fields"]
            grants.append({"device": dev, "grantor": grantor})
        return {"status": "OK", "service": svc, "grants": grants}

    if name == "vlink_issue_invite":
        svc = _check_service(args.get("service"))
        r = client.run(["INVITE", svc])
        if r["status"] != "OK":
            return r
        return {
            "status": "OK",
            "service": svc,
            "ttl_seconds": r.get("ttl"),
            "invite_payload": r.get("payload"),
        }

    if name == "vlink_cancel_invite":
        svc = _check_service(args.get("service"))
        return client.run(["CANCEL", svc])

    if name == "vlink_revoke":
        k = _check_key(args.get("key"))
        if args.get("service") is not None:
            svc = _check_service(args.get("service"))
            return client.run(["REVOKE", svc, k])
        return client.run(["REVOKE_DEVICE", k])

    if name == "vlink_relay_health":
        return probe_relays(relays)

    if name == "vlink_gateway_profile":
        return {"status": "OK", **profile_obj}

    raise KeyError(f"unknown tool: {name}")


class MCPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, args, client, bearer_token, relays, profile_obj):
        self.args = args
        self.client = client
        self.bearer_token = bearer_token
        self.relays = relays
        self.profile_obj = profile_obj
        self.sem = threading.BoundedSemaphore(16)
        if ipaddress.ip_address(args.bind).version == 6:
            self.address_family = socket.AF_INET6
        self.allowed_hosts = {
            f"127.0.0.1:{args.listen}",
            f"[::1]:{args.listen}",
            f"localhost:{args.listen}",
        }
        super().__init__((args.bind, args.listen), MCPHandler)

    def process_request(self, request, client_address):
        if not self.sem.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.sem.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(8.0)
            super().process_request_thread(request, client_address)
        finally:
            self.sem.release()


class MCPHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _send_json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _check_headers(self, require_json=False):
        host = (self.headers.get("Host") or "").strip().lower()
        if host not in self.server.allowed_hosts:
            self._send_json(403, {"error": "invalid host"})
            return False
        if self.headers.get("Origin") is not None:
            self._send_json(403, {"error": "browser cross-origin forbidden"})
            return False
        if require_json:
            ct = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if ct != "application/json":
                self._send_json(415, {"error": "application/json required"})
                return False
        if self.server.bearer_token:
            auth = self.headers.get("Authorization") or ""
            prefix = "Bearer "
            if not auth.startswith(prefix) or not hmac.compare_digest(
                auth[len(prefix):].encode("utf-8"), self.server.bearer_token.encode("utf-8")
            ):
                self._send_json(401, {"error": "unauthorized"})
                return False
        return True

    def do_GET(self):
        if not self._check_headers(require_json=False):
            return
        if self.path == "/health":
            self._send_json(200, {"ok": True, "service": "vlink-mcp", "gateway_port": self.server.args.port})
            return
        if self.path == "/health/relays":
            res = probe_relays(self.server.relays)
            code = 200 if (res["total"] == 0 or res["healthy_count"] > 0) else 503
            self._send_json(code, res)
            return
        self.send_error(404)

    def do_POST(self):
        if not self._check_headers(require_json=True):
            return
        if self.path not in ("/mcp", "/"):
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 262144:
                self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid body size"}})
                return
            req = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception as e:
            self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(e)}})
            return

        if not isinstance(req, dict):
            self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "request must be JSON object"}})
            return

        rid = req.get("id")
        method = req.get("method")
        params = req.get("params")
        if not isinstance(method, str) or not method:
            self._send_json(400, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32600, "message": "invalid method"}})
            return
        if params is None:
            params = {}
        if not isinstance(params, dict):
            self._send_json(400, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "params must be object"}})
            return

        if "id" not in req or method.startswith("notifications/"):
            self.send_response(202)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return

        if method == "initialize":
            self._send_json(200, {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "vlink-mcp", "version": "1.0.0"},
                },
            })
            return

        if method == "ping":
            self._send_json(200, {"jsonrpc": "2.0", "id": rid, "result": {}})
            return

        if method == "tools/list":
            self._send_json(200, {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}})
            return

        if method == "tools/call":
            tname = params.get("name")
            targs = params.get("arguments")
            if not isinstance(tname, str) or not tname:
                self._send_json(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "invalid tool name"}})
                return
            if targs is None:
                targs = {}
            if not isinstance(targs, dict):
                self._send_json(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "arguments must be object"}})
                return
            try:
                res = run_tool(self.server.client, self.server.relays, self.server.profile_obj, tname, targs)
                self._send_json(200, {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}],
                        "isError": res.get("status") not in ("OK", "END"),
                    },
                })
            except KeyError as e:
                self._send_json(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": str(e)}})
            except Exception as e:
                self._send_json(200, {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {"content": [{"type": "text", "text": f"error: {e}"}], "isError": True},
                })
            return

        self._send_json(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"unknown method: {method}"}})


def parse_args():
    p = argparse.ArgumentParser(description="Loopback Streamable HTTP MCP server for vlinkd")
    p.add_argument("--ctl", required=True, help="Path to vlink-ctl binary")
    p.add_argument("--home", required=True, help="Path to pre-paired admin identity directory")
    p.add_argument("--host", required=True, help="vlinkd TCP host (e.g. 127.0.0.1)")
    p.add_argument("--port", required=True, type=int, help="vlinkd TCP port (e.g. 17033)")
    p.add_argument("--gateway", required=True, help="64-hex-char gateway public key")
    p.add_argument("--bind", default="127.0.0.1", help="MCP HTTP bind address (127.0.0.1 or ::1)")
    p.add_argument("--listen", default=17090, type=int, help="MCP HTTP listen port (default 17090)")
    p.add_argument("--token-file", default="", help="Optional 0600 file containing required Bearer token")
    p.add_argument("--relays", default="", help="Optional comma-separated relay probes, e.g. primary=127.0.0.1:27011,backup=127.0.0.1:27031")
    p.add_argument("--lan-host", default="", help="LAN IPv4 of this gateway for client profile sync (e.g. 192.168.1.10)")
    p.add_argument("--profile-file", default="", help="Optional JSON file listing registered remote relays for vlink_gateway_profile")
    args = p.parse_args()
    ipaddress.ip_address(args.host)
    if not vconsole.key(args.gateway):
        raise SystemExit("invalid --gateway key")
    if not (1 <= args.port <= 65535 and 1 <= args.listen <= 65535):
        raise SystemExit("invalid port")
    if args.bind not in ("127.0.0.1", "::1"):
        raise SystemExit("refusing non-loopback --bind")
    args.client = args.ctl  # console.Client expects args.client
    return args


def main():
    args = parse_args()
    token = ""
    if args.token_file:
        tf = Path(args.token_file)
        if tf.stat().st_mode & 0o077:
            raise SystemExit("token file must not be group/world readable")
        token = tf.read_text(encoding="utf-8").strip()
        if len(token) < 16:
            raise SystemExit("token too short")
    relays = []
    if args.relays:
        for item in args.relays.split(","):
            item = item.strip()
            if not item or "=" not in item:
                continue
            name, hp = item.split("=", 1)
            host, port_s = hp.rsplit(":", 1)
            ipaddress.ip_address(host)
            relays.append((name.strip(), host.strip(), int(port_s)))
    profile_obj = {
        "gateway_id": args.gateway,
        "label": "NAS-vlinkd",
        "lan_host": args.lan_host or args.host,
        "lan_port": args.port,
        "relays": [],
    }
    if args.profile_file:
        pf = json.loads(Path(args.profile_file).read_text(encoding="utf-8"))
        if isinstance(pf, dict) and isinstance(pf.get("relays"), list):
            profile_obj["relays"] = pf["relays"]
    client = vconsole.Client(args)
    srv = MCPServer(args, client, token, relays, profile_obj)

    def stop(*_):
        threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        srv.serve_forever()
    finally:
        client.close()
        srv.server_close()


if __name__ == "__main__":
    main()
