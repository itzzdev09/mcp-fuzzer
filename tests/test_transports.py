import pytest

from mcpfuzz.cli import parse_header
from mcpfuzz.transports import HttpTransport, TransportError


def test_parse_header():
    assert parse_header("Authorization: Bearer x") == ("Authorization", "Bearer x")
    assert parse_header("X-Key:abc") == ("X-Key", "abc")
    assert parse_header("nocolon") is None
    assert parse_header(": novalue") is None


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:9000/mcp", "http://localhost:8080/", "http://[::1]:9000/",
    "http://10.0.0.5/mcp", "http://192.168.1.9/mcp", "http://172.16.3.4/mcp",
])
def test_http_allows_local(url):
    HttpTransport(url)  # must not raise


@pytest.mark.parametrize("url", [
    "http://example.com/mcp", "http://8.8.8.8/mcp", "https://api.evil.test/mcp",
])
def test_http_refuses_non_local_by_default(url):
    with pytest.raises(TransportError):
        HttpTransport(url)


def test_http_allow_remote_override():
    HttpTransport("http://example.com/mcp", allow_remote=True)  # must not raise


def test_sse_and_json_bodies_are_decoded():
    t = HttpTransport("http://127.0.0.1:9/mcp")
    t._ingest("application/json", b'{"jsonrpc":"2.0","id":1,"result":{"ok":true}}')
    t._ingest("text/event-stream",
              b'event: message\ndata: {"jsonrpc":"2.0","id":2,"result":{"n":2}}\n\n')
    import time
    assert t.receive(time.monotonic() + 1)["id"] == 1
    assert t.receive(time.monotonic() + 1)["id"] == 2
