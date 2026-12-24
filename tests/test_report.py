import json

from mcpfuzz.probes import Finding
from mcpfuzz.report import as_json, as_markdown, as_sarif

F = [
    Finding("command_injection", "run", "cmd", "p", "marker created", {"cmd": "p"}),
    Finding("ssrf", "fetch", "url", "u", "listener hit", {"url": "u"}),
]


def test_sarif_every_result_has_a_physical_location():
    sarif = json.loads(as_sarif(F))
    results = sarif["runs"][0]["results"]
    assert len(results) == 2
    for r in results:
        loc = r["locations"][0]
        assert loc["physicalLocation"]["artifactLocation"]["uri"]
        assert "startLine" in loc["physicalLocation"]["region"]
        assert r["partialFingerprints"]["mcpfuzz/v1"]


def test_sarif_is_valid_2_1_0():
    sarif = json.loads(as_sarif(F))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "mcpfuzz"
    assert {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]} == {
        "command_injection", "ssrf"}


def test_markdown_ranks_and_summarizes():
    md = as_markdown(F, ["python", "server.py"])
    assert "2 confirmed" in md
    # command injection outranks ssrf, so its heading comes first
    assert md.index("## 1. command_injection") < md.index("## 2. ssrf")


def test_empty_report_is_clean():
    assert "No findings" not in as_json([])  # json is just []
    assert as_json([]) == "[]"
    assert "No findings" in as_markdown([], ["x"])
