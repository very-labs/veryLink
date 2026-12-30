"""High-level vlinkd service directory & ACL allocation client for Python services."""

from __future__ import annotations

import json
from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import time
from typing import Any, Optional
from urllib.request import ProxyHandler, Request, build_opener

_SERVICE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*/[a-z0-9][a-z0-9_-]*/[a-z0-9][a-z0-9_-]*$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


@dataclass(frozen=True)
class ServiceEntry:
    name: str
    publisher: str
    host: str
    port: int
    title: str = ""
    description: str = ""
    category: str = ""
    protocol: str = "http"


class ServiceRegistryFile:
    """Atomic manager for vlinkd `services` registry files + sidecar `services.meta.json`."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.meta_path = self.path.with_name(f"{self.path.name}.meta.json")

    def read_meta(self) -> dict[str, dict[str, str]]:
        if not self.meta_path.is_file():
            return {}
        try:
            raw = json.loads(self.meta_path.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {}
        except (OSError, ValueError):
            return {}

    def list_entries(self) -> list[ServiceEntry]:
        if not self.path.is_file():
            return []
        meta = self.read_meta()
        out: list[ServiceEntry] = []
        for raw in self.path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) == 4 and parts[3].isdigit():
                m = meta.get(parts[0]) or {}
                out.append(
                    ServiceEntry(
                        parts[0],
                        parts[1],
                        parts[2],
                        int(parts[3]),
                        title=str(m.get("title") or ""),
                        description=str(m.get("description") or ""),
                        category=str(m.get("category") or ""),
                        protocol=str(m.get("protocol") or "http"),
                    )
                )
        return out

    def register(
        self,
        name: str,
        publisher: str,
        host: str,
        port: int,
        *,
        title: str = "",
        description: str = "",
        category: str = "",
        protocol: str = "http",
        backup: bool = True,
    ) -> ServiceEntry:
        if not _SERVICE_NAME_RE.match(name):
            raise ValueError(f"invalid 3-segment service name: {name!r}")
        if not _HEX64_RE.match(publisher):
            raise ValueError(f"invalid 64-hex publisher key: {publisher!r}")
        if not (1 <= int(port) <= 65535):
            raise ValueError(f"invalid port: {port}")
        entries = [e for e in self.list_entries() if e.name != name]
        entry = ServiceEntry(
            name,
            publisher.lower(),
            host.strip(),
            int(port),
            title=title.strip(),
            description=description.strip(),
            category=category.strip(),
            protocol=protocol.strip() or "http",
        )
        entries.append(entry)
        self._write_atomic(entries, backup=backup)
        if title or description or category:
            meta = self.read_meta()
            meta[name] = {
                "title": entry.title or name,
                "description": entry.description,
                "category": entry.category,
                "protocol": entry.protocol,
            }
            self._write_meta_atomic(meta)
        return entry

    def unregister(self, name: str, *, backup: bool = True) -> bool:
        cur = self.list_entries()
        nxt = [e for e in cur if e.name != name]
        if len(nxt) == len(cur):
            return False
        self._write_atomic(nxt, backup=backup)
        meta = self.read_meta()
        if name in meta:
            meta.pop(name, None)
            self._write_meta_atomic(meta)
        return True

    def _write_meta_atomic(self, meta: dict[str, dict[str, str]]) -> None:
        self.meta_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.meta_path.with_name(f".{self.meta_path.name}.tmp-{os.getpid()}")
        tmp.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.meta_path)

    def _write_atomic(self, entries: list[ServiceEntry], *, backup: bool) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if backup and self.path.is_file():
            bak = self.path.with_name(f"{self.path.name}.bak-{time.strftime('%Y%m%d%H%M%S')}")
            shutil.copy2(self.path, bak)
        tmp = self.path.with_name(f".{self.path.name}.tmp-{os.getpid()}")
        body = "".join(f"{e.name} {e.publisher} {e.host} {e.port}\n" for e in entries)
        tmp.write_text(body, encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)


@dataclass(frozen=True)
class VlinkdService:
    name: str
    publisher: str = ""
    ttl_ms: int = 0


class VlinkdClient:
    """Client for querying, allocating, and authorizing named services on vlinkd via its MCP HTTP endpoint.

    Uses standard-library urllib with proxy bypass for loopback/LAN calls.
    """

    def __init__(self, mcp_url: str, *, token: str = "", timeout: float = 8.0) -> None:
        self.mcp_url = mcp_url.rstrip("/")
        self.token = token.strip()
        self.timeout = timeout
        self._opener = build_opener(ProxyHandler({}))
        self._req_id = 0

    def _call_tool(self, name: str, arguments: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        self._req_id += 1
        payload = {
            "jsonrpc": "2.0",
            "id": self._req_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments or {}},
        }
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        req = Request(
            self.mcp_url,
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with self._opener.open(req, timeout=self.timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        if "error" in body:
            raise RuntimeError(f"vlinkd RPC error: {body['error']}")
        result = body.get("result") or {}
        content = result.get("content") or []
        if content and isinstance(content[0], dict) and "text" in content[0]:
            text = content[0]["text"]
            try:
                return json.loads(text)
            except ValueError:
                return {"text": text}
        return result if isinstance(result, dict) else {"result": result}

    def list_services(self) -> list[str]:
        res = self._call_tool("vlink_list_services")
        svs = res.get("services")
        if isinstance(svs, list):
            return [str(s) for s in svs]
        return []

    def service_status(self, service: str) -> VlinkdService:
        res = self._call_tool("vlink_service_status", {"service": service})
        return VlinkdService(
            name=service,
            publisher=str(res.get("publisher") or ""),
            ttl_ms=int(res.get("ttl_ms") or 0),
        )

    def list_grants(self, service: str) -> list[str]:
        res = self._call_tool("vlink_list_grants", {"service": service})
        grants = res.get("grants")
        return [str(g) for g in grants] if isinstance(grants, list) else []

    def issue_invite(self, service: str) -> dict[str, Any]:
        return self._call_tool("vlink_issue_invite", {"service": service})
