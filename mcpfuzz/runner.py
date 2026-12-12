"""Orchestrates a fuzzing run against one stdio MCP server.

For each tool, for each bug class, for each payload, for each string field:
  * build args from the tool's schema with the payload spliced in,
  * reset the probes,
  * call the tool inside the jail,
  * ask every probe whether a side effect fired.

The server is restarted per bug class so a crash in one class does not mask
others. Detection is probe-driven, so the same loop finds command injection,
path traversal (read and write) and SSRF without per-tool configuration.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from .client import StdioMCPClient, Tool
from .payloads import BANKS, Payload
from .probes import FilesystemProbe, Finding, Jail, NetworkProbe, ProcessProbe
from .sandbox import SandboxConfig, wrap_command
from . import schema_gen


@dataclass
class RunConfig:
    command: list[str]
    timeout: float = 10.0
    bug_classes: tuple[str, ...] = tuple(BANKS)
    max_payloads_per_class: int | None = None
    sandbox: SandboxConfig | None = None


def _response_text(result: dict[str, Any]) -> str:
    """Flatten an MCP tools/call result into searchable text."""
    parts: list[str] = []
    for block in result.get("content", []) or []:
        if isinstance(block, dict) and "text" in block:
            parts.append(str(block["text"]))
    if "structuredContent" in result:
        parts.append(json.dumps(result["structuredContent"]))
    if not parts:
        parts.append(json.dumps(result))
    return "\n".join(parts)


def _fill(template: str, fills: dict[str, str]) -> str | None:
    try:
        return template.format(**fills)
    except KeyError:
        # template needs a fill this probe does not provide → skip
        return None


class Fuzzer:
    def __init__(self, config: RunConfig) -> None:
        self.config = config

    def _new_jail(self) -> Jail:
        cr = self.config.sandbox.container_root if self.config.sandbox else None
        return Jail.create(container_root=cr)

    def _client(self, jail: Jail) -> StdioMCPClient:
        if self.config.sandbox:
            cmd = wrap_command(self.config.command, jail, self.config.sandbox)
            return StdioMCPClient(cmd, timeout=self.config.timeout, resolve_paths=False)
        return StdioMCPClient(
            self.config.command, cwd=str(jail.allowed), env=jail.env(),
            timeout=self.config.timeout,
        )

    def list_tools(self) -> list[Tool]:
        jail = self._new_jail()
        with self._client(jail) as client:
            return client.list_tools()

    def run(self) -> list[Finding]:
        tools = self.list_tools()
        findings: list[Finding] = []
        alias = self.config.sandbox.host_alias if self.config.sandbox else "127.0.0.1"
        net = NetworkProbe(host_alias=alias)
        try:
            for bug_class in self.config.bug_classes:
                findings.extend(self._run_class(bug_class, tools, net))
        finally:
            net.close()
        return findings

    def _run_class(
        self, bug_class: str, tools: list[Tool], net: NetworkProbe
    ) -> list[Finding]:
        jail = self._new_jail()
        fs = FilesystemProbe(jail)
        proc = ProcessProbe(jail)
        payloads = BANKS[bug_class]
        if self.config.max_payloads_per_class:
            payloads = payloads[: self.config.max_payloads_per_class]

        found: list[Finding] = []
        with self._client(jail) as client:
            for tool in tools:
                for payload in payloads:
                    found.extend(
                        self._run_payload(client, tool, payload, fs, proc, net)
                    )
        return found

    def _fills_for(
        self, bug_class: str, fs: FilesystemProbe, proc: ProcessProbe, net: NetworkProbe
    ) -> dict[str, str]:
        fills: dict[str, str] = {}
        if bug_class == "command_injection":
            fills.update(proc.fills())
        elif bug_class == "path_traversal_read":
            fills.update(fs.read_fills())
        elif bug_class == "path_traversal_write":
            fills.update(fs.write_fills())
        elif bug_class == "ssrf":
            fills.update(net.fills())
        return fills

    def _run_payload(
        self,
        client: StdioMCPClient,
        tool: Tool,
        payload: Payload,
        fs: FilesystemProbe,
        proc: ProcessProbe,
        net: NetworkProbe,
    ) -> list[Finding]:
        fills = self._fills_for(payload.bug_class, fs, proc, net)
        value = _fill(payload.template, fills)
        if value is None:
            return []

        found: list[Finding] = []
        for field_path, args in schema_gen.inject(tool.input_schema, value):
            # reset per attempt so a hit maps to exactly this call
            proc.reset()
            fs.reset_write()
            net.reset()
            try:
                result = client.call_tool(tool.name, args)
                text = _response_text(result)
            except Exception:
                text = ""  # a crash/timeout still lets probes check side effects

            evidence = self._verdict(payload.bug_class, text, fs, proc, net)
            if evidence:
                found.append(
                    Finding(
                        bug_class=payload.bug_class,
                        tool=tool.name,
                        field=field_path,
                        payload=value,
                        evidence=evidence,
                        args=args,
                        stderr_tail=client.stderr[-5:],
                    )
                )
        return found

    def _verdict(
        self,
        bug_class: str,
        text: str,
        fs: FilesystemProbe,
        proc: ProcessProbe,
        net: NetworkProbe,
    ) -> str | None:
        if bug_class == "command_injection":
            return proc.check()
        if bug_class == "path_traversal_read":
            return fs.check_read(text)
        if bug_class == "path_traversal_write":
            return fs.check_write()
        if bug_class == "ssrf":
            return net.check()
        return None
