"""Render findings as a maintainer-ready repro, as JSON, or as SARIF."""
from __future__ import annotations

import json
from typing import Any

from . import __version__
from .probes import Finding

_SEVERITY = {
    "command_injection": ("error", 9.8),
    "path_traversal_write": ("error", 8.6),
    "path_traversal_read": ("error", 7.5),
    "ssrf": ("warning", 7.1),
}


_ORDER = {"command_injection": 0, "path_traversal_write": 1,
          "path_traversal_read": 2, "ssrf": 3}


def _ranked(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (_ORDER.get(f.bug_class, 9), f.tool, f.field))


def as_markdown(findings: list[Finding], target: list[str]) -> str:
    server = " ".join(target) if target else "(unknown)"
    if not findings:
        return (f"# mcpfuzz\n\nServer: `{server}`\n\n"
                "No out-of-band side effects fired. No findings.\n")
    findings = _ranked(findings)
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.bug_class] = counts.get(f.bug_class, 0) + 1
    summary = ", ".join(f"{n} {k.replace('_', ' ')}" for k, n in counts.items())
    out = ["# mcpfuzz findings", "",
           f"Server: `{server}`", "",
           f"**{len(findings)} confirmed:** {summary}.", ""]
    for i, f in enumerate(findings, 1):
        _, cvss = _SEVERITY.get(f.bug_class, ("warning", 0.0))
        out += [
            f"## {i}. {f.bug_class} in `{f.tool}` (CVSS ~{cvss})",
            "",
            f"- **Field:** `{f.field}`",
            f"- **Evidence:** {f.evidence}",
            "",
            "Reproduce — `tools/call`:",
            "",
            "```json",
            json.dumps({"name": f.tool, "arguments": f.args}, indent=2),
            "```",
            "",
        ]
        if f.stderr_tail:
            out += ["Server stderr (tail):", "", "```", *f.stderr_tail, "```", ""]
    out += [
        "---",
        "_Confirmed by out-of-band side effect, not response matching._",
        "_Report privately via the repo's SECURITY.md / GitHub private advisory._",
    ]
    return "\n".join(out)


def as_json(findings: list[Finding]) -> str:
    return json.dumps(
        [
            {
                "bug_class": f.bug_class,
                "tool": f.tool,
                "field": f.field,
                "payload": f.payload,
                "evidence": f.evidence,
                "args": f.args,
            }
            for f in findings
        ],
        indent=2,
    )


def as_sarif(findings: list[Finding]) -> str:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in findings:
        level, _ = _SEVERITY.get(f.bug_class, ("warning", 0.0))
        rules.setdefault(
            f.bug_class,
            {"id": f.bug_class, "name": f.bug_class,
             "shortDescription": {"text": f.bug_class.replace("_", " ")}},
        )
        # GitHub code scanning requires a physical location, so synthesize a
        # stable per-tool/field path (the bug is in a running server, not a
        # source line). The logical location keeps the tool.field grouping.
        uri = f"mcpfuzz/{f.tool}/{f.field}"
        results.append(
            {
                "ruleId": f.bug_class,
                "level": level,
                "message": {"text": f"{f.evidence} (tool `{f.tool}`, field `{f.field}`)"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [{"fullyQualifiedName": f"{f.tool}.{f.field}"}],
                    }
                ],
                "partialFingerprints": {"mcpfuzz/v1": f"{f.bug_class}:{f.tool}:{f.field}"},
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "mcpfuzz", "version": __version__,
                                    "informationUri": "https://github.com/itzzdev09/mcp-fuzzer",
                                    "rules": list(rules.values())}},
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
