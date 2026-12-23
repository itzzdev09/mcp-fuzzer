"""Capture a real mcpfuzz run against the bundled vulnerable server and write
``docs/samples.json`` that drives the demo page.

The page cannot run the fuzzer live (it needs a subprocess, a network listener
and, for real isolation, Docker). So we record a genuine run here at build time
and play it back in the browser. Everything the page shows — tools, payloads,
evidence — comes from this actual run; only the volatile temp paths and tokens
are replaced with stable placeholders so the output is reproducible.

    python docs/build.py
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from mcpfuzz import __version__  # noqa: E402
from mcpfuzz.client import StdioMCPClient  # noqa: E402
from mcpfuzz.payloads import BANKS  # noqa: E402
from mcpfuzz.probes import Jail  # noqa: E402
from mcpfuzz.report import _SEVERITY  # noqa: E402
from mcpfuzz.runner import Fuzzer, RunConfig  # noqa: E402

EXAMPLE = ROOT / "examples" / "vulnerable_server.py"
BUG_TITLES = {
    "command_injection": "Command injection",
    "path_traversal_read": "Path traversal (read)",
    "path_traversal_write": "Path traversal (write)",
    "ssrf": "SSRF / outbound",
}
PROBE = {
    "command_injection": "ProcessProbe — watches for a marker file the injected command writes",
    "path_traversal_read": "FilesystemProbe — plants a canary secret outside the jail and watches the output",
    "path_traversal_write": "FilesystemProbe — watches for a file written outside the workspace",
    "ssrf": "NetworkProbe — runs a local listener and watches for a request carrying its token",
}
SIGNAL = {
    "command_injection": "a marker file appeared on disk",
    "path_traversal_read": "the canary secret came back in the tool output",
    "path_traversal_write": "a file was written outside the workspace",
    "ssrf": "the listener received a request with the one-time token",
}


def _scrub(text: str) -> str:
    """Replace volatile jail paths and hex tokens with stable placeholders."""
    text = re.sub(r"[A-Za-z]:\\\\?[^\s\"']*mcpfuzz_jail_\w+", r"<jail>", text)
    text = re.sub(r"/[^\s\"']*mcpfuzz_jail_\w+", r"<jail>", text)
    text = re.sub(r"\bmcpfuzz_jail_\w+", "<jail>", text)
    text = re.sub(r"(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])", "<token>", text)
    text = re.sub(r"\b\d{4,5}\b(?=/|\")", "<port>", text)
    return text


def main() -> None:
    findings = Fuzzer(RunConfig(command=[sys.executable, str(EXAMPLE)], timeout=8)).run()
    by_class = {f.bug_class: f for f in findings}

    # tool list (names + descriptions + which bug each one hides)
    jail = Jail.create()
    with StdioMCPClient([sys.executable, str(EXAMPLE)],
                        cwd=str(jail.allowed), env=jail.env()) as c:
        tools = [{"name": t.name, "description": t.description,
                  "schema": t.input_schema} for t in c.list_tools()]

    records = []
    for bug_class, f in sorted(by_class.items(),
                               key=lambda kv: _SEVERITY.get(kv[0], ("", 0))[1],
                               reverse=True):
        level, cvss = _SEVERITY.get(bug_class, ("warning", 0.0))
        records.append({
            "bug_class": bug_class,
            "title": BUG_TITLES.get(bug_class, bug_class),
            "tool": f.tool,
            "field": f.field,
            "cvss": cvss,
            "level": level,
            "probe": PROBE[bug_class],
            "signal": SIGNAL[bug_class],
            "payload": _scrub(f.payload),
            "evidence": _scrub(f.evidence),
            "args": json.loads(_scrub(json.dumps(f.args))),
            # how many payloads this class tries before it stops at the first hit
            "payloads_in_bank": len(BANKS[bug_class]),
        })

    data = {
        "version": __version__,
        "server": "examples/vulnerable_server.py",
        "server_source": EXAMPLE.read_text(encoding="utf-8"),
        "tools": tools,
        "findings": records,
        "total_payloads": sum(len(v) for v in BANKS.values()),
    }
    out = Path(__file__).parent / "samples.json"
    out.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(f"wrote {out} — {len(records)} findings across {len(tools)} tools")


if __name__ == "__main__":
    main()
