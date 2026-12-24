"""How mcpfuzz talks to a server: stdio (a subprocess) or Streamable HTTP.

A transport hides the wire format. It ships JSON-RPC objects and hands back
decoded ones, so the client (client.py) is the same for a local subprocess and
a remote HTTP endpoint. Only stdio has a ``stderr`` tail.

MCP defines two transports:
  * stdio            — newline-delimited JSON-RPC over the child's stdin/stdout
  * Streamable HTTP  — JSON-RPC POSTed to one URL; the reply is either a single
                       JSON body or an SSE stream (``text/event-stream``)
"""
from __future__ import annotations

import ipaddress
import json
import os
import queue
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlsplit


class TransportError(RuntimeError):
    pass


def _addresses(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Every address ``host`` stands for; empty when it does not resolve."""
    if not host:  # some systems resolve "" to this machine
        return []
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        return [ipaddress.ip_address(i[4][0].split("%")[0]) for i in infos]
    except (OSError, ValueError):
        return []


def _is_own_address(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if ip.is_loopback:
        return True
    family = socket.AF_INET if ip.version == 4 else socket.AF_INET6
    try:  # the OS only lets us bind an address that belongs to this machine
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.bind((str(ip), 0))
        return True
    except OSError:
        return False


def on_this_machine(url: str) -> bool:
    """True when every address behind ``url`` belongs to this machine."""
    ips = _addresses(urlsplit(url).hostname or "")
    return bool(ips) and all(_is_own_address(ip) for ip in ips)


class Transport:
    """Base class. Subclasses move whole JSON-RPC objects, not bytes."""

    stderr: list[str] = []

    def start(self) -> None: ...
    def send(self, obj: dict[str, Any]) -> None: ...
    def receive(self, deadline: float) -> dict[str, Any] | None:
        """Next decoded object, or None if ``deadline`` passes first."""
        ...

    def close(self) -> None: ...

    def __enter__(self) -> "Transport":
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


# -- stdio ---------------------------------------------------------------
class StdioTransport(Transport):
    def __init__(self, command: list[str], cwd: str | None = None,
                 env: dict[str, str] | None = None, resolve_paths: bool = True) -> None:
        self._origin_cwd = os.getcwd()
        self.command = self._resolve(command) if resolve_paths else list(command)
        self.cwd = cwd
        self.env = env
        self._proc: subprocess.Popen[str] | None = None
        self._lines: "queue.Queue[str]" = queue.Queue()
        self._stderr: list[str] = []

    def _resolve(self, command: list[str]) -> list[str]:
        # A relative script path (examples/x.py) would be looked up inside the
        # jail cwd and never found, so make file args absolute before spawning.
        out = []
        for arg in command:
            cand = os.path.join(self._origin_cwd, arg)
            out.append(os.path.abspath(cand) if os.path.isfile(cand) else arg)
        return out

    def start(self) -> None:
        try:
            self._proc = subprocess.Popen(
                self.command, cwd=self.cwd, env=self.env,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, bufsize=1, encoding="utf-8", errors="replace",
            )
        except (OSError, ValueError) as e:
            raise TransportError(f"could not launch server: {e}") from e
        threading.Thread(target=self._pump_stdout, daemon=True).start()
        threading.Thread(target=self._pump_stderr, daemon=True).start()

    def _pump_stdout(self) -> None:
        assert self._proc and self._proc.stdout
        for line in self._proc.stdout:
            line = line.strip()
            if line:
                self._lines.put(line)

    def _pump_stderr(self) -> None:
        assert self._proc and self._proc.stderr
        for line in self._proc.stderr:
            self._stderr.append(line.rstrip("\n"))

    def send(self, obj: dict[str, Any]) -> None:
        if not self._proc or self._proc.stdin is None or self._proc.poll() is not None:
            raise TransportError("server process is not running")
        try:
            self._proc.stdin.write(json.dumps(obj) + "\n")
            self._proc.stdin.flush()
        except (OSError, ValueError) as e:
            raise TransportError(f"server stdin closed: {e}") from e

    def receive(self, deadline: float) -> dict[str, Any] | None:
        while time.monotonic() < deadline:
            try:
                line = self._lines.get(timeout=max(0.02, deadline - time.monotonic()))
            except queue.Empty:
                if self._proc and self._proc.poll() is not None and self._lines.empty():
                    return None  # process exited, nothing more will come
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue  # a banner / log line on stdout, not JSON-RPC
            if isinstance(obj, dict):
                return obj
        return None

    def close(self) -> None:
        if self._proc and self._proc.poll() is None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=3)
            except Exception:
                self._proc.kill()

    @property
    def stderr(self) -> list[str]:  # type: ignore[override]
        return list(self._stderr)


# -- streamable http -----------------------------------------------------
class HttpTransport(Transport):
    """MCP Streamable HTTP: one POST per request; the reply is JSON or SSE.

    Only loopback / RFC1918 hosts are allowed unless ``allow_remote`` is set,
    so a stray command line cannot aim the fuzzer at a public endpoint.
    """

    def __init__(self, url: str, headers: dict[str, str] | None = None,
                 allow_remote: bool = False) -> None:
        self.url = url
        self.headers = headers or {}
        self.allow_remote = allow_remote
        self.session_id: str | None = None
        self._replies: "queue.Queue[dict[str, Any]]" = queue.Queue()
        self._guard_host()

    def _guard_host(self) -> None:
        if self.allow_remote or on_this_machine(self.url):
            return
        host = urlsplit(self.url).hostname or ""
        ips = _addresses(host)
        if not ips:
            raise TransportError(
                f"refusing to contact {host!r}: cannot confirm it is a local server. "
                "Pass --allow-remote if you own it.")
        if not all(ip.is_private for ip in ips):
            raise TransportError(
                f"refusing to contact {host!r}: it is not a local or private "
                "address. Pass --allow-remote if you own it.")

    def start(self) -> None:
        pass  # stateless until the first send

    def send(self, obj: dict[str, Any]) -> None:
        body = json.dumps(obj).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            **self.headers,
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        req = urllib.request.Request(self.url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 (local only)
                sid = resp.headers.get("Mcp-Session-Id")
                if sid:
                    self.session_id = sid
                self._ingest(resp.headers.get("Content-Type", ""), resp.read())
        except urllib.error.HTTPError as e:
            # A notification (no id) may legitimately get 202 Accepted and no body.
            if obj.get("id") is None and e.code in (200, 202, 204):
                return
            raise TransportError(f"HTTP {e.code} from server: {e.reason}") from e
        except (urllib.error.URLError, OSError) as e:
            raise TransportError(f"cannot reach {self.url}: {getattr(e, 'reason', e)}") from e

    def _ingest(self, content_type: str, raw: bytes) -> None:
        text = raw.decode("utf-8", "replace").strip()
        if not text:
            return
        if "text/event-stream" in content_type:
            for block in text.split("\n\n"):
                data = "".join(line[5:].lstrip() for line in block.splitlines()
                               if line.startswith("data:"))
                if data:
                    self._try_put(data)
        else:
            self._try_put(text)

    def _try_put(self, data: str) -> None:
        try:
            obj = json.loads(data)
        except json.JSONDecodeError:
            return
        for item in (obj if isinstance(obj, list) else [obj]):
            if isinstance(item, dict):
                self._replies.put(item)

    def receive(self, deadline: float) -> dict[str, Any] | None:
        try:
            return self._replies.get(timeout=max(0.0, deadline - time.monotonic()))
        except queue.Empty:
            return None

    def close(self) -> None:
        if not self.session_id:
            return
        try:  # best-effort session teardown
            req = urllib.request.Request(
                self.url, method="DELETE",
                headers={"Mcp-Session-Id": self.session_id, **self.headers})
            urllib.request.urlopen(req, timeout=5).close()  # noqa: S310
        except Exception:
            pass
