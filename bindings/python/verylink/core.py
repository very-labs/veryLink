"""Low-level ctypes bindings for libvlink_py (thin C11 FFI over libvlink_core)."""

from __future__ import annotations

import ctypes
import operator
import os
import sys
from pathlib import Path
from typing import Optional


class VLinkError(RuntimeError):
    """Raised when a libvlink_py C call returns a non-zero vlink_result."""

    def __init__(self, code: int, message: str = "") -> None:
        self.code = code
        super().__init__(message or f"vlink error code {code}")


_LIB: Optional[ctypes.CDLL] = None


def _default_lib_names() -> list[str]:
    if sys.platform == "darwin":
        return ["libvlink_py.dylib"]
    if sys.platform == "win32":
        return ["vlink_py.dll", "libvlink_py.dll"]
    return ["libvlink_py.so"]


def _candidate_paths() -> list[Path]:
    env_p = os.environ.get("VERYLINK_LIB_PATH", "").strip()
    out: list[Path] = []
    if env_p:
        out.append(Path(env_p))
    here = Path(__file__).resolve()
    repo_root = here.parents[3]
    for d in (here.parent, repo_root / "build", repo_root / "build-py", Path("/usr/local/lib")):
        for name in _default_lib_names():
            out.append(d / name)
    return out


def load_library(path: Optional[str | Path] = None) -> ctypes.CDLL:
    global _LIB
    if _LIB is not None and path is None:
        return _LIB
    candidates = [Path(path)] if path is not None else _candidate_paths()
    last_err: Optional[Exception] = None
    lib: Optional[ctypes.CDLL] = None
    for p in candidates:
        if p.is_file():
            try:
                lib = ctypes.CDLL(str(p))
                break
            except OSError as exc:
                last_err = exc
    if lib is None:
        for name in _default_lib_names():
            try:
                lib = ctypes.CDLL(name)
                break
            except OSError as exc:
                last_err = exc
    if lib is None:
        raise RuntimeError(
            f"Could not locate libvlink_py shared library. Build with -DVLINK_BUILD_PYTHON=ON or set VERYLINK_LIB_PATH. Last error: {last_err}"
        )

    lib.vlink_py_version.argtypes = []
    lib.vlink_py_version.restype = ctypes.c_char_p

    lib.vlink_py_open_node.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_uint16,
        ctypes.c_uint16,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.vlink_py_open_node.restype = ctypes.c_int

    lib.vlink_py_close_node.argtypes = [ctypes.c_void_p]
    lib.vlink_py_close_node.restype = None

    lib.vlink_py_node_public_key.argtypes = [ctypes.c_void_p]
    lib.vlink_py_node_public_key.restype = ctypes.c_char_p

    lib.vlink_py_node_udp_port.argtypes = [ctypes.c_void_p]
    lib.vlink_py_node_udp_port.restype = ctypes.c_uint16

    lib.vlink_py_node_tcp_port.argtypes = [ctypes.c_void_p]
    lib.vlink_py_node_tcp_port.restype = ctypes.c_uint16

    lib.vlink_py_node_poll.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.vlink_py_node_poll.restype = ctypes.c_int

    lib.vlink_py_dial_tcp.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_uint16,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.vlink_py_dial_tcp.restype = ctypes.c_int

    lib.vlink_py_session_state.argtypes = [ctypes.c_void_p]
    lib.vlink_py_session_state.restype = ctypes.c_int

    lib.vlink_py_session_close.argtypes = [ctypes.c_void_p]
    lib.vlink_py_session_close.restype = None

    lib.vlink_py_service_key_valid.argtypes = [ctypes.c_char_p]
    lib.vlink_py_service_key_valid.restype = ctypes.c_int

    lib.vlink_py_dir_exchange.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_uint32,
        ctypes.c_char_p,
        ctypes.c_size_t,
    ]
    lib.vlink_py_dir_exchange.restype = ctypes.c_int

    if path is None:
        _LIB = lib
    return lib


def version(lib_path: Optional[str | Path] = None) -> str:
    raw = load_library(lib_path).vlink_py_version()
    return raw.decode("utf-8") if raw else ""


def service_key_valid(key: str, lib_path: Optional[str | Path] = None) -> bool:
    return bool(load_library(lib_path).vlink_py_service_key_valid(key.encode("utf-8")))


def _timeout(value: int, *, poll: bool = False) -> int:
    # The FFI uses a signed int for poll (-1 waits indefinitely) and uint32_t
    # for dial/exchange (0 selects the existing default). Never wrap a timeout.
    value = operator.index(value)
    lo, hi = (-1, 0x7fffffff) if poll else (0, 0xffffffff)
    if not lo <= value <= hi:
        raise ValueError(f"timeout_ms must be in [{lo}, {hi}]")
    return value


class Session:
    """Active Noise_XXpsk3 encrypted veryLink session."""

    def __init__(self, node: "Node", handle: ctypes.c_void_p) -> None:
        self._node = node
        self._handle: Optional[ctypes.c_void_p] = handle
        node._sessions.add(self)

    @property
    def state(self) -> int:
        if self._handle is None or self._node._handle is None:
            return 2
        return int(self._node._lib.vlink_py_session_state(self._handle))

    def directory_exchange(self, gateway_id: str, command: str, *, timeout_ms: int = 5000) -> str:
        if self._handle is None or self._node._handle is None:
            raise VLinkError(-1, "session or node is closed")
        buf = ctypes.create_string_buffer(1024)
        rc = self._node._lib.vlink_py_dir_exchange(
            self._node._handle,
            self._handle,
            gateway_id.encode("utf-8"),
            command.encode("utf-8"),
            _timeout(timeout_ms),
            buf,
            len(buf),
        )
        if rc != 0:
            raise VLinkError(rc, f"directory_exchange failed with code {rc}")
        return buf.value.decode("utf-8", "replace")

    def close(self) -> None:
        handle, self._handle = self._handle, None
        self._node._sessions.discard(self)
        if handle is not None and self._node._handle is not None:
            self._node._lib.vlink_py_session_close(handle)

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()


class Node:
    """Owner-thread veryLink node with pinned X25519 identity."""

    def __init__(
        self,
        identity_home: str | Path,
        *,
        bind_addr: str = "127.0.0.1",
        listen_port: int = 0,
        tcp_port: int = 0,
        lib_path: Optional[str | Path] = None,
    ) -> None:
        self._lib = load_library(lib_path)
        # Each successful dial pins a native session until explicit close or
        # the owner's close. A weak set would lose abandoned native retains.
        self._sessions: set[Session] = set()
        handle = ctypes.c_void_p()
        rc = self._lib.vlink_py_open_node(
            str(identity_home).encode("utf-8"),
            bind_addr.encode("utf-8"),
            int(listen_port),
            int(tcp_port),
            ctypes.byref(handle),
        )
        if rc != 0 or not handle.value:
            raise VLinkError(rc, f"vlink_py_open_node failed with code {rc}")
        self._handle: Optional[ctypes.c_void_p] = handle

    @property
    def public_key(self) -> str:
        if self._handle is None:
            return ""
        raw = self._lib.vlink_py_node_public_key(self._handle)
        return raw.decode("utf-8") if raw else ""

    @property
    def udp_port(self) -> int:
        return int(self._lib.vlink_py_node_udp_port(self._handle)) if self._handle else 0

    @property
    def tcp_port(self) -> int:
        return int(self._lib.vlink_py_node_tcp_port(self._handle)) if self._handle else 0

    def poll(self, timeout_ms: int = 10) -> int:
        if self._handle is None:
            return -1
        return int(self._lib.vlink_py_node_poll(self._handle, _timeout(timeout_ms, poll=True)))

    def dial_tcp(self, peer_id: str, host: str, tcp_port: int, *, timeout_ms: int = 5000) -> Session:
        if self._handle is None:
            raise VLinkError(-1, "node is closed")
        sess = ctypes.c_void_p()
        rc = self._lib.vlink_py_dial_tcp(
            self._handle,
            peer_id.encode("utf-8"),
            host.encode("utf-8"),
            int(tcp_port),
            _timeout(timeout_ms),
            ctypes.byref(sess),
        )
        if rc != 0 or not sess.value:
            raise VLinkError(rc, f"vlink_py_dial_tcp failed with code {rc}")
        return Session(self, sess)

    def close(self) -> None:
        if self._handle is not None:
            for child in tuple(self._sessions):
                child.close()
            handle, self._handle = self._handle, None
            self._lib.vlink_py_close_node(handle)

    def __enter__(self) -> "Node":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()
