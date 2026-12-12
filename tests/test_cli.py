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
