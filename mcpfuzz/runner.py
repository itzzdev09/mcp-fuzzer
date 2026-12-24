"""Orchestrates a fuzzing run against one MCP server (stdio or HTTP).

For each tool, each bug class, each string field, each payload:
  * build valid args from the tool's schema with the payload spliced in,
  * reset the probes,
  * call the tool (inside the jail for stdio; the probes still apply to HTTP),
  * ask every probe whether a side effect fired out of band.

Detection is probe-driven, so one loop covers command injection, path
traversal (read and write) and SSRF with no per-tool configuration. By default
the loop stops testing a (tool, field, class) as soon as one payload confirms
it — one solid repro per vulnerable field, no duplicates. ``deep=True`` keeps
going and reports every payload that fires.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from . import schema_gen
from .client import HttpMCPClient, MCPClient, MCPClientError, StdioMCPClient, Tool
from .payloads import BANKS, Payload
from .probes import FilesystemProbe, Finding, Jail, NetworkProbe, ProcessProbe
from .sandbox import SandboxConfig, wrap_command
from .transports import TransportError, on_this_machine


@dataclass
class HttpConfig:
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    allow_remote: bool = False


@dataclass
class RunConfig:
    command: list[str] = field(default_factory=list)
    timeout: float = 10.0
    startup_timeout: float | None = None
    bug_classes: tuple[str, ...] = tuple(BANKS)
    max_payloads_per_class: int | None = None
    sandbox: SandboxConfig | None = None
    http: HttpConfig | None = None
    deep: bool = False  # report every firing payload, not just the first per field


class FuzzError(RuntimeError):
    """The run could not start (server never initialized, etc.)."""


def _response_text(result: dict[str, Any]) -> str:
    """Flatten an MCP tools/call result into searchable text."""
    parts: list[str] = []
    for block in result.get("content", []) or []:
        if isinstance(block, dict):
            parts.append(str(block.get("text", block)))
    if "structuredContent" in result:
        parts.append(json.dumps(result["structuredContent"]))
    if not parts:
        parts.append(json.dumps(result))
    return "\n".join(parts)


def _fill(template: str, fills: dict[str, str]) -> str | None:
    try:
        return template.format(**fills)
    except (KeyError, IndexError, ValueError):
        return None  # template needs a fill this probe does not provide → skip


class Fuzzer:
    def __init__(self, config: RunConfig) -> None:
        self.config = config
        if config.http and config.sandbox:
            raise FuzzError("--sandbox applies to stdio servers, not --url")

    # -- wiring ----------------------------------------------------------
    def _new_jail(self) -> Jail:
        cr = self.config.sandbox.container_root if self.config.sandbox else None
        return Jail.create(container_root=cr)

    def _client(self, jail: Jail) -> MCPClient:
        c = self.config
        if c.http:
            return HttpMCPClient(c.http.url, headers=c.http.headers,
                                 allow_remote=c.http.allow_remote,
                                 timeout=c.timeout, startup_timeout=c.startup_timeout)
        if c.sandbox:
            cmd = wrap_command(c.command, jail, c.sandbox)
            return StdioMCPClient(cmd, timeout=c.timeout, resolve_paths=False,
                                  startup_timeout=c.startup_timeout)
        return StdioMCPClient(c.command, cwd=str(jail.allowed), env=jail.env(),
                              timeout=c.timeout, startup_timeout=c.startup_timeout)

    def _net_alias(self) -> str:
        return self.config.sandbox.host_alias if self.config.sandbox else "127.0.0.1"

    def list_tools(self) -> list[Tool]:
        jail = self._new_jail()
        try:
            with self._client(jail) as client:
                return client.list_tools()
        except (MCPClientError, TransportError, TimeoutError) as e:
            raise FuzzError(str(e)) from e

    # -- run -------------------------------------------------------------
    def _require_local_server(self) -> None:
        """Every probe is local, so a server elsewhere could never set one off."""
        http = self.config.http
        if http and not on_this_machine(http.url):
            raise FuzzError(
                f"{urlsplit(http.url).hostname or http.url!r} is not this machine. "
                "mcpfuzz proves bugs with local files and a local listener, so a "
                "server elsewhere would look clean even if it is vulnerable. "
                "Run mcpfuzz on the machine that hosts the server.")

    def run(self) -> list[Finding]:
        self._require_local_server()
        tools = self.list_tools()
        if not tools:
            raise FuzzError("the server exposes no tools, so there is nothing to fuzz")
        findings: list[Finding] = []
        net = NetworkProbe(host_alias=self._net_alias())
        try:
            for bug_class in self.config.bug_classes:
                findings.extend(self._run_class(bug_class, tools, net))
        finally:
            net.close()
        return _dedup(findings)

    def _run_class(self, bug_class: str, tools: list[Tool],
                   net: NetworkProbe) -> list[Finding]:
        jail = self._new_jail()
        fs, proc = FilesystemProbe(jail), ProcessProbe(jail)
        payloads = BANKS[bug_class]
        if self.config.max_payloads_per_class:
            payloads = payloads[: self.config.max_payloads_per_class]

        found: list[Finding] = []
        try:
            with self._client(jail) as client:
                for tool in tools:
                    for field_path in schema_gen.string_targets(tool.input_schema):
                        hit = self._probe_field(client, tool, field_path, bug_class,
                                                payloads, fs, proc, net)
                        found.extend(hit)
        except (MCPClientError, TransportError, TimeoutError) as e:
            # The server died partway (common when fuzzing). Keep what we proved
            # and move on to the next class, which restarts it.
            for f in found:
                f.stderr_tail = f.stderr_tail or [f"run ended early: {e}"]
        return found

    def _probe_field(self, client: MCPClient, tool: Tool, field_path: str,
                     bug_class: str, payloads: list[Payload], fs: FilesystemProbe,
                     proc: ProcessProbe, net: NetworkProbe) -> list[Finding]:
        out: list[Finding] = []
        for payload in payloads:
            value = _fill(payload.template,
                          self._fills_for(bug_class, fs, proc, net))
            if value is None:
                continue
            args = schema_gen.build_args(tool.input_schema, field_path, value)
            proc.reset(); fs.reset_write(); net.reset()
            try:
                text = _response_text(client.call_tool(tool.name, args))
            except (MCPClientError, TimeoutError):
                text = ""  # a crash/timeout still lets probes check side effects
            evidence = self._verdict(bug_class, text, fs, proc, net)
            if evidence:
                out.append(Finding(bug_class=bug_class, tool=tool.name, field=field_path,
                                   payload=value, evidence=evidence, args=args,
                                   stderr_tail=client.stderr[-5:]))
                if not self.config.deep:
                    break  # one solid repro per (tool, field, class)
        return out

    def _fills_for(self, bug_class: str, fs: FilesystemProbe,
                   proc: ProcessProbe, net: NetworkProbe) -> dict[str, str]:
        return {"command_injection": proc.fills,
                "path_traversal_read": fs.read_fills,
                "path_traversal_write": fs.write_fills,
                "ssrf": net.fills}[bug_class]()

    def _verdict(self, bug_class: str, text: str, fs: FilesystemProbe,
                 proc: ProcessProbe, net: NetworkProbe) -> str | None:
        return {"command_injection": proc.check,
                "path_traversal_read": lambda: fs.check_read(text),
                "path_traversal_write": fs.check_write,
                "ssrf": net.check}[bug_class]()


def _dedup(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str]] = set()
    out: list[Finding] = []
    for f in findings:
        key = (f.bug_class, f.tool, f.field)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out
