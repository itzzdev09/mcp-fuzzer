import sys

import pytest

from mcpfuzz.runner import Fuzzer, FuzzError, RunConfig

EX = [sys.executable, "examples/vulnerable_server.py"]


def _run(**kw):
    return Fuzzer(RunConfig(command=EX, timeout=8, **kw)).run()


def test_stdio_finds_all_four_classes():
    classes = {f.bug_class for f in _run()}
    assert classes == {"command_injection", "path_traversal_read",
                       "path_traversal_write", "ssrf"}


def test_findings_are_deduped_to_one_per_field():
    findings = _run()
    keys = [(f.bug_class, f.tool, f.field) for f in findings]
    assert len(keys) == len(set(keys))


def test_deep_mode_reports_more_than_default():
    assert len(_run(deep=True)) >= len(_run())


def test_a_server_that_never_initializes_is_a_clean_error():
    bad = Fuzzer(RunConfig(command=[sys.executable, "-c", "import time; time.sleep(30)"],
                           timeout=1, startup_timeout=1))
    with pytest.raises(FuzzError):
        bad.run()


def test_a_missing_server_command_is_a_clean_error():
    bad = Fuzzer(RunConfig(command=["definitely-not-a-real-binary-xyz"], timeout=2))
    with pytest.raises(FuzzError):
        bad.list_tools()


def test_http_and_sandbox_are_mutually_exclusive():
    from mcpfuzz.runner import HttpConfig
    from mcpfuzz.sandbox import SandboxConfig
    with pytest.raises(FuzzError):
        Fuzzer(RunConfig(http=HttpConfig(url="http://127.0.0.1:9/mcp"),
                         sandbox=SandboxConfig()))
