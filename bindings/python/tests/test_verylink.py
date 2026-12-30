"""Tests for veryLink Python ctypes bindings and VlinkdClient."""

from __future__ import annotations

import ctypes
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import Mock, patch

import verylink


class VeryLinkPythonBindingTests(unittest.TestCase):
    def fake_node(self):
        lib = Mock()

        def open_handle(*args):
            ctypes.cast(args[-1], ctypes.POINTER(ctypes.c_void_p))[0] = 123
            return 0

        lib.vlink_py_open_node.side_effect = open_handle
        lib.vlink_py_dial_tcp.side_effect = open_handle
        with patch("verylink.core.load_library", return_value=lib):
            return verylink.Node("unused"), lib

    def test_children_release_once_before_parent(self):
        node, lib = self.fake_node()
        first = node.dial_tcp("a" * 64, "localhost", 1)
        second = node.dial_tcp("b" * 64, "localhost", 2)
        lib.reset_mock()
        first.close()
        first.close()
        node.close()
        node.close()
        second.close()
        self.assertEqual(second.state, 2)
        with self.assertRaises(verylink.VLinkError):
            second.directory_exchange("id", "LIST")
        self.assertEqual([call[0] for call in lib.mock_calls], [
            "vlink_py_session_close", "vlink_py_session_close", "vlink_py_close_node"])

    def test_timeout_ranges_and_redacted_errors(self):
        node, lib = self.fake_node()
        with node, node.dial_tcp("a" * 64, "localhost", 1, timeout_ms=0) as session:
            for timeout in (-1, 2**32):
                with self.assertRaises(ValueError):
                    session.directory_exchange("id", "LIST", timeout_ms=timeout)
                with self.assertRaises(ValueError):
                    node.dial_tcp("id", "host", 1, timeout_ms=timeout)
            for timeout in (-2, 2**31):
                with self.assertRaises(ValueError):
                    node.poll(timeout)
            lib.vlink_py_dir_exchange.assert_not_called()
            lib.vlink_py_dir_exchange.return_value = -12
            with self.assertRaises(verylink.VLinkError) as caught:
                session.directory_exchange("id", "sensitive-argument")
            self.assertNotIn("sensitive-argument", str(caught.exception))
            self.assertEqual(caught.exception.code, -12)
            lib.vlink_py_dial_tcp.side_effect = None
            lib.vlink_py_dial_tcp.return_value = -6
            with self.assertRaises(verylink.VLinkError) as caught:
                node.dial_tcp("id", "private-host", 1)
            self.assertNotIn("private-host", str(caught.exception))

    def test_load_shared_library_and_open_secure_node(self):
        ver = verylink.version()
        self.assertRegex(ver, r"^\d+\.\d+\.\d+$")
        with tempfile.TemporaryDirectory(prefix="vlink-py-node-") as tmp:
            os.chmod(tmp, 0o700)
            with verylink.Node(tmp, bind_addr="127.0.0.1", listen_port=0, tcp_port=0) as node:
                pk = node.public_key
                self.assertEqual(len(pk), 64)
                self.assertTrue(all(c in "0123456789abcdef" for c in pk.lower()))
                self.assertGreater(node.udp_port, 0)
                self.assertGreaterEqual(node.poll(5), 0)

    def test_service_key_validation(self):
        # Three-segment vlinkd service names require valid 64-hex peer keys for gateway IDs
        self.assertTrue(verylink.service_key_valid("a" * 64))
        self.assertFalse(verylink.service_key_valid("not-a-valid-key"))

    def test_vlinkd_mcp_client_service_allocation_flow(self):
        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(length).decode("utf-8"))
                tname = req["params"]["name"]
                if tname == "vlink_list_services":
                    payload = {"services": ["home/nas/ha", "home/nas/mcp", "home/macmini/tts"]}
                elif tname == "vlink_service_status":
                    payload = {"publisher": "b" * 64, "ttl_ms": 29500}
                elif tname == "vlink_list_grants":
                    payload = {"grants": ["c" * 64]}
                elif tname == "vlink_issue_invite":
                    payload = {"invite": "vlink://invite/demo", "ttl_s": 120}
                else:
                    payload = {}
                resp = json.dumps(
                    {"jsonrpc": "2.0", "id": req["id"], "result": {"content": [{"type": "text", "text": json.dumps(payload)}]}}
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

            def log_message(self, *_args):
                return

        srv = HTTPServer(("127.0.0.1", 0), _Handler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            cli = verylink.VlinkdClient(f"http://127.0.0.1:{srv.server_port}/mcp", token="test-tok")
            self.assertEqual(cli.list_services(), ["home/nas/ha", "home/nas/mcp", "home/macmini/tts"])
            st = cli.service_status("home/nas/ha")
            self.assertEqual(st.publisher, "b" * 64)
            self.assertEqual(st.ttl_ms, 29500)
            self.assertEqual(cli.list_grants("home/nas/ha"), ["c" * 64])
            inv = cli.issue_invite("home/nas/ha")
            self.assertEqual(inv["ttl_s"], 120)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_service_registry_file_register_and_unregister(self):
        with tempfile.TemporaryDirectory(prefix="vlink-reg-") as tmp:
            reg = verylink.ServiceRegistryFile(Path(tmp) / "services")
            pub = "1" * 64
            reg.register(
                "home/nas/ha",
                pub,
                "127.0.0.1",
                8123,
                title="全屋智能（HA）",
                description="米家/家电状态查询与自动化控制面板",
                category="smart_home",
            )
            reg.register("home/admin/mcp", pub, "127.0.0.1", 47800)
            entries = reg.list_entries()
            self.assertEqual([e.name for e in entries], ["home/nas/ha", "home/admin/mcp"])
            self.assertEqual(entries[0].title, "全屋智能（HA）")
            self.assertEqual(entries[0].category, "smart_home")
            with self.assertRaises(ValueError):
                reg.register("bad-name", pub, "127.0.0.1", 8080)
            self.assertTrue(reg.unregister("home/nas/ha"))
            self.assertEqual([e.name for e in reg.list_entries()], ["home/admin/mcp"])
            self.assertNotIn("home/nas/ha", reg.read_meta())


if __name__ == "__main__":
    unittest.main()
