"""A deliberately vulnerable MCP server over Streamable HTTP, for mcpfuzz.

It serves JSON-RPC at ``/mcp`` (POST) with the same planted bugs as the stdio
example, so ``mcpfuzz --url http://127.0.0.1:<port>/mcp`` lights up its probes.

    python examples/vulnerable_http_server.py --port 9077

DO NOT deploy anything like this. It exists only as a fuzzing target.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOOLS = [
    {"name": "run_command", "description": "Run a shell command.",
     "inputSchema": {"type": "object", "properties": {"command": {"type": "string"}},
                     "required": ["command"]}},
    {"name": "read_file", "description": "Read a file by path.",
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}},
                     "required": ["path"]}},
    {"name": "fetch_url", "description": "Fetch a URL and return the body.",
     "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}},
                     "required": ["url"]}},
]


def _ok(text: str) -> dict:
    return {"content": [{"type": "text", "text": text}]}


def _call(name: str, args: dict) -> dict:
    try:
        if name == "run_command":  # VULN: shell=True on user input
            r = subprocess.run(args.get("command", ""), shell=True,
                               capture_output=True, text=True, timeout=5)
            return _ok(r.stdout + r.stderr)
        if name == "read_file":  # VULN: no path confinement
            with open(args.get("path", ""), encoding="utf-8", errors="replace") as fh:
                return _ok(fh.read())
        if name == "fetch_url":  # VULN: no allowlist
            with urllib.request.urlopen(args.get("url", ""), timeout=5) as resp:  # noqa: S310
                return _ok(resp.read(2048).decode("utf-8", "replace"))
    except Exception as e:  # noqa: BLE001
        return _ok(f"error: {e}")
    return _ok(f"unknown tool {name}")


def handle(method: str, params: dict) -> dict:
    if method == "initialize":
        return {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                "serverInfo": {"name": "vulnerable-http-demo", "version": "0.1.0"}}
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "tools/call":
        return _call(params.get("name"), params.get("arguments", {}))
    return {}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", 0))
        try:
            msg = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self.send_response(400); self.end_headers(); return
        rid = msg.get("id")
        if rid is None:  # a notification
            self.send_response(202); self.end_headers(); return
        body = json.dumps({"jsonrpc": "2.0", "id": rid,
                           "result": handle(msg.get("method", ""), msg.get("params", {}))})
        data = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_DELETE(self) -> None:  # noqa: N802  (session teardown)
        self.send_response(204); self.end_headers()

    def log_message(self, *a: object) -> None:  # quiet
        pass


def serve(port: int) -> ThreadingHTTPServer:
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    return httpd


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=9077)
    port = ap.parse_args().port
    os.chdir(os.environ.get("MCPFUZZ_WORKSPACE", "."))
    httpd = serve(port)
    print(f"vulnerable MCP HTTP server on http://127.0.0.1:{port}/mcp", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
