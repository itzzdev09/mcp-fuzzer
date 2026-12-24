import socket
import threading
import time

import pytest

from mcpfuzz.cli import main
from mcpfuzz.runner import Fuzzer, FuzzError, HttpConfig, RunConfig

serve = pytest.importorskip("examples.vulnerable_http_server").serve


@pytest.fixture
def http_server():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    httpd = serve(port)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    time.sleep(0.2)
    try:
        yield f"http://127.0.0.1:{port}/mcp"
    finally:
        httpd.shutdown()


def test_http_lists_and_fuzzes(http_server):
    f = Fuzzer(RunConfig(http=HttpConfig(url=http_server), timeout=5))
    assert {t.name for t in f.list_tools()} == {"run_command", "read_file", "fetch_url"}
    classes = {x.bug_class for x in f.run()}
    assert {"command_injection", "path_traversal_read", "ssrf"} <= classes


def test_http_single_bug_class(http_server):
    f = Fuzzer(RunConfig(http=HttpConfig(url=http_server), timeout=5,
                         bug_classes=("ssrf",)))
    found = f.run()
    assert found and all(x.bug_class == "ssrf" for x in found)


@pytest.mark.parametrize("allow_remote", [False, True])
def test_fuzzing_another_machine_is_an_error_not_a_clean_run(allow_remote, monkeypatch):
    f = Fuzzer(RunConfig(http=HttpConfig(url="http://192.0.2.10/mcp",
                                         allow_remote=allow_remote)))
    monkeypatch.setattr(f, "list_tools", lambda: pytest.fail("contacted the server"))
    with pytest.raises(FuzzError, match="not this machine"):
        f.run()


def test_cli_exits_2_for_another_machine(capsys):
    assert main(["--url", "http://192.0.2.10/mcp", "--allow-remote"]) == 2
    assert "is not this machine" in capsys.readouterr().err
