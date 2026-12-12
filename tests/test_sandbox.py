from pathlib import Path

from mcpfuzz.probes import Jail
from mcpfuzz.sandbox import SandboxConfig, wrap_command


def test_container_path_identity_without_sandbox():
    jail = Jail.create()
    p = jail.root / "a" / "b.txt"
    assert jail.container_path(p) == str(p)


def test_container_path_maps_into_jail():
    jail = Jail.create(container_root="/jail")
    assert jail.container_path(jail.root) == "/jail"
    assert jail.workspace_path() == "/jail/workspace"
    nested = jail.root / "secret" / "canary.txt"
    assert jail.container_path(nested) == "/jail/secret/canary.txt"


def test_workspace_env_is_container_view():
    jail = Jail.create(container_root="/jail")
    env = jail.workspace_env()
    assert env["MCPFUZZ_WORKSPACE"] == "/jail/workspace"
    assert env["TMPDIR"] == "/jail/workspace"


def test_wrap_command_structure():
    jail = Jail.create(container_root="/jail")
    cfg = SandboxConfig(image="img:test", mounts=[("/host/ex", "/app")])
    cmd = wrap_command(["python", "/app/server.py"], jail, cfg)

    # docker run ... <flags> ... IMAGE <server argv>
    assert cmd[:3] == ["docker", "run", "--rm"]
    assert cmd.count("img:test") == 1
    img = cmd.index("img:test")
    assert cmd[img + 1:] == ["python", "/app/server.py"]

    # hardening present
    joined = " ".join(cmd)
    assert "--cap-drop ALL" in joined
    assert "--read-only" in cmd
    assert "no-new-privileges" in joined
    assert "--pids-limit" in cmd

    # jail bind mount + workspace workdir + controlled env + ro extra mount
    assert any(a.endswith(":/jail") for a in cmd)
    assert "/jail/workspace" in cmd  # -w value
    assert "MCPFUZZ_WORKSPACE=/jail/workspace" in cmd
    assert any(a == "/host/ex:/app:ro" for a in cmd)


def test_wrap_command_user_optional():
    jail = Jail.create(container_root="/jail")
    assert "--user" not in wrap_command(["x"], jail, SandboxConfig())
    cmd = wrap_command(["x"], jail, SandboxConfig(user="1000:1000"))
    assert "--user" in cmd and "1000:1000" in cmd
