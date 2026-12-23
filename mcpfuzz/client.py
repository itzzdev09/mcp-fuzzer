"""An MCP client over a pluggable transport (stdio or HTTP).

It speaks just enough of the protocol to initialize, list tools and call them.
``StdioMCPClient`` is kept as a thin convenience wrapper so existing callers
and tests keep working.

The ``initialize`` handshake gets its own, larger ``startup_timeout``: a cold
Docker container or a heavy server can take far longer to answer the first
request than it does to answer a tool call, and the two should not share one
budget (that mismatch is what timed the CI sandbox out).
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from .transports import HttpTransport, StdioTransport, Transport, TransportError

PROTOCOL_VERSION = "2025-06-18"
# Older servers may only know an earlier revision; we accept whatever they
# answer with rather than insisting on ours.
_FALLBACK_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")


@dataclass
class Tool:
    name: str
    description: str
    input_schema: dict[str, Any] = field(default_factory=dict)


class MCPClientError(RuntimeError):
    pass


class MCPClient:
    def __init__(self, transport: Transport, timeout: float = 10.0,
                 startup_timeout: float | None = None) -> None:
        self.transport = transport
        self.timeout = timeout
        self.startup_timeout = startup_timeout if startup_timeout is not None \
            else max(30.0, timeout * 3)
        self._id = 0
        self.server_info: dict[str, Any] = {}
        self.protocol_version = PROTOCOL_VERSION

    # -- lifecycle -------------------------------------------------------
    def __enter__(self) -> "MCPClient":
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def start(self) -> None:
        self.transport.start()
        self._initialize()

    def close(self) -> None:
        self.transport.close()

    # -- rpc -------------------------------------------------------------
    def _next_id(self) -> int:
        self._id += 1
        return self._id

    def _request(self, method: str, params: dict[str, Any] | None = None,
                 timeout: float | None = None) -> dict[str, Any]:
        rid = self._next_id()
        self.transport.send({"jsonrpc": "2.0", "id": rid, "method": method,
                             "params": params or {}})
        deadline = time.monotonic() + (self.timeout if timeout is None else timeout)
        while True:
            obj = self.transport.receive(deadline)
            if obj is None:
                raise TimeoutError(
                    f"no response to {method!r} within "
                    f"{self.timeout if timeout is None else timeout:.0f}s")
            if obj.get("id") != rid:
                continue  # a notification or an unrelated response
            if "error" in obj:
                raise MCPClientError(str(obj["error"]))
            return obj.get("result", {})

    def _notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        self.transport.send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def _initialize(self) -> None:
        try:
            result = self._request("initialize", {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "mcpfuzz", "version": _version()},
            }, timeout=self.startup_timeout)
        except TransportError as e:
            raise MCPClientError(f"initialize failed: {e}") from e
        self.server_info = result.get("serverInfo", {}) or {}
        self.protocol_version = result.get("protocolVersion", PROTOCOL_VERSION)
        self._notify("notifications/initialized")

    # -- high level ------------------------------------------------------
    def list_tools(self) -> list[Tool]:
        tools: list[Tool] = []
        cursor: str | None = None
        for _ in range(50):  # bounded, in case a server paginates forever
            params = {"cursor": cursor} if cursor else {}
            result = self._request("tools/list", params)
            for t in result.get("tools", []) or []:
                tools.append(Tool(
                    name=t.get("name", ""),
                    description=t.get("description", "") or "",
                    input_schema=t.get("inputSchema") or t.get("input_schema") or {},
                ))
            cursor = result.get("nextCursor")
            if not cursor:
                break
        return tools

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return self._request("tools/call", {"name": name, "arguments": arguments})

    @property
    def stderr(self) -> list[str]:
        return list(getattr(self.transport, "stderr", []))


class StdioMCPClient(MCPClient):
    """Convenience: build a stdio transport and client in one step."""

    def __init__(self, command: list[str], cwd: str | None = None,
                 env: dict[str, str] | None = None, timeout: float = 10.0,
                 resolve_paths: bool = True, startup_timeout: float | None = None) -> None:
        super().__init__(
            StdioTransport(command, cwd=cwd, env=env, resolve_paths=resolve_paths),
            timeout=timeout, startup_timeout=startup_timeout)


class HttpMCPClient(MCPClient):
    def __init__(self, url: str, headers: dict[str, str] | None = None,
                 allow_remote: bool = False, timeout: float = 10.0,
                 startup_timeout: float | None = None) -> None:
        super().__init__(HttpTransport(url, headers=headers, allow_remote=allow_remote),
                         timeout=timeout, startup_timeout=startup_timeout)


def _version() -> str:
    from . import __version__
    return __version__
