"""Render findings as a maintainer-ready repro, as JSON, or as SARIF."""
from __future__ import annotations

import json
from typing import Any

from .probes import Finding

_SEVERITY = {
    "command_injection": ("error", 9.8),
    "path_traversal_write": ("error", 8.6),
    "path_traversal_read": ("error", 7.5),
    "ssrf": ("warning", 7.1),
}


def as_markdown(findings: list[Finding], command: list[str]) -> str:
    if not findings:
        return "# mcpfuzz\n\nNo side effects observed. No findings.\n"
    out = ["# mcpfuzz findings", "", f"Server: `{' '.join(command)}`", ""]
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
        results.append(
            {
                "ruleId": f.bug_class,
                "level": level,
                "message": {"text": f"{f.evidence} (tool `{f.tool}`, field `{f.field}`)"},
                "locations": [
                    {"logicalLocations": [{"fullyQualifiedName": f"{f.tool}.{f.field}"}]}
                ],
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "mcpfuzz", "version": "0.0.1",
                                    "rules": list(rules.values())}},
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
