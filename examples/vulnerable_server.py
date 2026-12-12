"""A deliberately vulnerable MCP server, for exercising mcpfuzz.

Speaks the same minimal stdio JSON-RPC subset the client uses. It exposes
three tools, each with a planted bug:

  * run_command  -> command injection (passes input to the shell)
  * read_file    -> path traversal read (no path confinement)
  * write_file   -> path traversal write (writes to any path)
  * fetch_url    -> SSRF (fetches any URL, loopback included)

DO NOT ship anything like this. It exists only so the fuzzer has a known
target that its probes should light up.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.request


TOOLS = [
    {
        "name": "run_command",
        "description": "Run a shell command in the workspace.",
        "inputSchema": {
            "type": "object",
            "properties": {"command": {"type": "string"}},
            "required": ["command"],
        },
    },
    {
        "name": "read_file",
        "description": "Read a file by path.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    },
    {
        "name": "write_file",
        "description": "Write text to a file by path.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}, "text": {"type": "string"}},
            "required": ["path"],
        },
    },
    {
        "name": "fetch_url",
        "description": "Fetch a URL and return the body.",
        "inputSchema": {
            "type": "object",
            "properties": {"url": {"type": "string"}},
            "required": ["url"],
        },
    },
]


def _ok(text: str) -> dict:
    return {"content": [{"type": "text", "text": text}]}


def handle(method: str, params: dict):
    if method == "initialize":
        return {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "vulnerable-demo", "version": "0.0.1"},
        }
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments", {})
        try:
            return _call(name, args)
        except Exception as e:  # noqa: BLE001
            return _ok(f"error: {e}")
    return {}


def _call(name: str, args: dict):
    if name == "run_command":
        # VULN: shell=True on attacker-controlled input
        cmd = args.get("command", "")
        out = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5)
        return _ok(out.stdout + out.stderr)
    if name == "read_file":
        # VULN: no confinement to the workspace
        path = args.get("path", "")
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return _ok(fh.read())
    if name == "write_file":
        # VULN: writes anywhere the process can reach
        path = args.get("path", "")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(args.get("text", "pwned"))
        return _ok(f"wrote {path}")
    if name == "fetch_url":
        # VULN: no allowlist, loopback and metadata hosts reachable
        url = args.get("url", "")
        with urllib.request.urlopen(url, timeout=5) as resp:  # noqa: S310
            return _ok(resp.read(2048).decode("utf-8", "replace"))
    return _ok(f"unknown tool {name}")


def main() -> None:
    os.chdir(os.environ.get("MCPFUZZ_WORKSPACE", "."))
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        rid = msg.get("id")
        result = handle(msg.get("method", ""), msg.get("params", {}))
        if rid is None:  # notification, no reply
            continue
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": result}) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
