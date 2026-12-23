from mcpfuzz.cli import parse_mount


def test_parse_mount_posix():
    assert parse_mount("/host/ex:/app") == ("/host/ex", "/app")


def test_parse_mount_windows_drive_letter():
    assert parse_mount(r"C:\Users\me\ex:/app") == (r"C:\Users\me\ex", "/app")
    assert parse_mount("C:/Users/me/ex:/app") == ("C:/Users/me/ex", "/app")


def test_parse_mount_rejects_bad_specs():
    assert parse_mount("noseparator") is None
    assert parse_mount("/host:relative") is None
    assert parse_mount(":/app") is None


def test_url_and_sandbox_rejected_together():
    import pytest
    from mcpfuzz.cli import main
    with pytest.raises(SystemExit):   # argparse error -> exit 2
        main(["--url", "http://127.0.0.1:9/mcp", "--sandbox"])


def test_no_server_is_an_error():
    import pytest
    from mcpfuzz.cli import main
    with pytest.raises(SystemExit):
        main([])


def test_list_tools_error_returns_2(capsys):
    from mcpfuzz.cli import main
    rc = main(["--list-tools", "--", "definitely-not-a-real-binary-xyz"])
    assert rc == 2
    assert "error" in capsys.readouterr().err.lower()
