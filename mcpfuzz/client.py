"""Minimal MCP stdio client (JSON-RPC 2.0 over newline-delimited stdio).

Dependency-light on purpose: speaks just enough of the protocol to
initialize, list tools, and call them. Works offline against any server
launched as a subprocess (``command`` + ``args``).
"""
from __future__ import annotations

import json
import os
import subprocess
import threading
import queue
from dataclasses import dataclass, field
from typing import Any


@dataclass
class Tool:
    name: str
    description: str
    input_schema: dict[str, Any] = field(default_factory=dict)


class MCPClientError(RuntimeError):
    pass


class StdioMCPClient:
    """Speaks MCP over a child process' stdin/stdout.

    The child is launched in ``cwd`` (the jail) with ``env`` so probes can
    control where the server is allowed to read and write.
    """

    def __init__(
        self,
        command: list[str],
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout: float = 10.0,
        resolve_paths: bool = True,
    ) -> None:
        # Resolve file-path args to absolute *now*, before we spawn in the
        # jail cwd — otherwise a relative script path (e.g. examples/x.py)
        # would be looked up inside the jail and never found. Skipped in
        # sandbox mode, where the command's paths are container paths.
        self._origin_cwd = os.getcwd()
        self.command = self._resolve_command(command) if resolve_paths else list(command)
        self.cwd = cwd
        self.env = env
        self.timeout = timeout
        self._proc: subprocess.Popen[str] | None = None
        self._id = 0
        self._stderr: list[str] = []
        self._reader: threading.Thread | None = None
        self._lines: "queue.Queue[str]" = queue.Queue()

    def _resolve_command(self, command: list[str]) -> list[str]:
        out: list[str] = []
        for i, arg in enumerate(command):
            cand = os.path.join(self._origin_cwd, arg)
            if os.path.isfile(cand):
                out.append(os.path.abspath(cand))
            else:
                out.append(arg)  # bare executable on PATH, or a flag
        return out

    # -- lifecycle -------------------------------------------------------
    def __enter__(self) -> "StdioMCPClient":
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def start(self) -> None:
        self._proc = subprocess.Popen(
            self.command,
            cwd=self.cwd,
            env=self.env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self._reader = threading.Thread(target=self._pump_stdout, daemon=True)
        self._reader.start()
        threading.Thread(target=self._pump_stderr, daemon=True).start()
        self._initialize()

    def close(self) -> None:
        if self._proc and self._proc.poll() is None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=3)
            except Exception:
                self._proc.kill()

    # -- io threads ------------------------------------------------------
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

    # -- rpc -------------------------------------------------------------
    def _next_id(self) -> int:
        self._id += 1
        return self._id

    def _send(self, method: str, params: dict[str, Any] | None = None) -> int:
        assert self._proc and self._proc.stdin
        rid = self._next_id()
        msg = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}
        self._proc.stdin.write(json.dumps(msg) + "\n")
        self._proc.stdin.flush()
        return rid

    def _notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        assert self._proc and self._proc.stdin
        msg = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        self._proc.stdin.write(json.dumps(msg) + "\n")
        self._proc.stdin.flush()

    def _await(self, rid: int) -> dict[str, Any]:
        """Read lines until we see the response for ``rid`` (ignores notifications)."""
        import time

        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            try:
                line = self._lines.get(timeout=max(0.05, deadline - time.monotonic()))
            except queue.Empty:
                break
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if obj.get("id") == rid:
                if "error" in obj:
                    raise MCPClientError(str(obj["error"]))
                return obj.get("result", {})
        raise TimeoutError(f"no response to request {rid} within {self.timeout}s")

    def _initialize(self) -> None:
        rid = self._send(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "mcpfuzz", "version": "0.0.1"},
            },
        )
        self._await(rid)
        self._notify("notifications/initialized")

    # -- high level ------------------------------------------------------
    def list_tools(self) -> list[Tool]:
        rid = self._send("tools/list")
        result = self._await(rid)
        tools: list[Tool] = []
        for t in result.get("tools", []):
            tools.append(
                Tool(
                    name=t.get("name", ""),
                    description=t.get("description", ""),
                    input_schema=t.get("inputSchema") or t.get("input_schema") or {},
                )
            )
        return tools

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        rid = self._send("tools/call", {"name": name, "arguments": arguments})
        return self._await(rid)

    @property
    def stderr(self) -> list[str]:
        return list(self._stderr)
