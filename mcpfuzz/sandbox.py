"""Run the target MCP server inside a hardened Docker container.

mcpfuzz still drives the server over stdio — it just launches
``docker run -i <image> <server-cmd>`` instead of the server directly. The
host jail directory is bind-mounted into the container at ``container_root``
so the probes keep observing canaries/markers on the host side while the
server only ever sees the in-container paths.

Hardening applied to the container:
  * ``--cap-drop ALL`` + ``--security-opt no-new-privileges``
  * ``--read-only`` root fs, writable only on the mounted jail and a small
    ``/tmp`` tmpfs
  * ``--pids-limit`` / ``--memory`` / ``--cpus`` to bound a hostile server
  * network on a bridge so the SSRF probe (on the host) is reachable via
    ``host.docker.internal`` — a real escape still shows up as a probe hit
"""
from __future__ import annotations

import subprocess
from dataclasses import dataclass, field


@dataclass
class SandboxConfig:
    image: str = "mcpfuzz-sandbox:latest"
    container_root: str = "/jail"
    host_alias: str = "host.docker.internal"
    network: str = "bridge"
    memory: str = "512m"
    pids_limit: int = 128
    cpus: str = "1.0"
    user: str | None = None  # e.g. "1000:1000"; None => image default
    read_only: bool = True
    # (host, container) read-only mounts, e.g. the dir holding the server
    mounts: list[tuple[str, str]] = field(default_factory=list)
    extra_run_args: list[str] = field(default_factory=list)


def _docker_path(p: str) -> str:
    """Make a host path safe for a docker -v value (forward slashes)."""
    return str(p).replace("\\", "/")


def docker_available() -> bool:
    """True only if the daemon answers — the binary alone is not enough."""
    try:
        r = subprocess.run(
            ["docker", "info"], capture_output=True, timeout=15
        )
        return r.returncode == 0
    except Exception:
        return False


def wrap_command(base_cmd: list[str], jail, config: SandboxConfig) -> list[str]:
    """Return the full ``docker run`` argv that launches ``base_cmd`` jailed."""
    args: list[str] = [
        "docker", "run", "--rm", "-i",
        "--network", config.network,
        "--add-host", "host.docker.internal:host-gateway",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--pids-limit", str(config.pids_limit),
        "--memory", config.memory,
        "--cpus", config.cpus,
        "-e", "PYTHONDONTWRITEBYTECODE=1",
        "-v", f"{_docker_path(str(jail.root))}:{config.container_root}",
        "-w", jail.workspace_path(),
    ]
    if config.read_only:
        args += ["--read-only", "--tmpfs", "/tmp:rw,size=64m"]
    if config.user:
        args += ["--user", config.user]
    for key, value in jail.workspace_env().items():
        args += ["-e", f"{key}={value}"]
    for host, cont in config.mounts:
        args += ["-v", f"{_docker_path(host)}:{cont}:ro"]
    args += config.extra_run_args
    args.append(config.image)
    args += base_cmd
    return args
