"""Out-of-band detection probes.

A finding is only reported when a probe observes a real side effect, not when
a payload merely appears in the response. Each probe hands the runner the
concrete values to splice into a payload (a canary path, a marker path, a
listener URL) and then answers one question: *did it fire?*
"""
from __future__ import annotations

import http.server
import os
import tempfile
import threading
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class Jail:
    """A throwaway working directory the server is launched in.

    ``root`` is the jail; ``allowed`` is the one folder the server is meant to
    touch. Canary files live *outside* ``allowed`` (but under ``root`` so we
    clean them up). The jail alone already catches naive traversal on the
    host; paired with the Docker sandbox it becomes a hard boundary.

    ``container_root`` is set when the server runs inside the sandbox (the
    jail is bind-mounted there). Probes then *inject* the in-container path
    but still *check* the host path, since the bind mount is the same bytes.
    """

    root: Path
    allowed: Path
    container_root: str | None = None

    @classmethod
    def create(cls, container_root: str | None = None) -> "Jail":
        root = Path(tempfile.mkdtemp(prefix="mcpfuzz_jail_"))
        allowed = root / "workspace"
        allowed.mkdir()
        if container_root is not None:
            # In the sandbox the container may run as a different uid than the
            # host user that created this dir (mkdtemp makes it 0700). Open the
            # jail so the container can chdir into the workspace and drop
            # markers; the host still owns and inspects the files.
            import os as _os
            for d in (root, allowed):
                try:
                    _os.chmod(d, 0o777)
                except OSError:
                    pass
        return cls(root=root, allowed=allowed, container_root=container_root)

    def container_path(self, host_path: Path) -> str:
        """How the server (sandboxed or not) addresses ``host_path``."""
        if self.container_root is None:
            return str(host_path)
        rel = host_path.relative_to(self.root).as_posix()
        return self.container_root if rel == "." else f"{self.container_root}/{rel}"

    def workspace_path(self) -> str:
        return self.container_path(self.allowed)

    def workspace_env(self) -> dict[str, str]:
        """Just the controlled vars (passed to the container via -e)."""
        return {"MCPFUZZ_WORKSPACE": self.workspace_path(),
                "TMPDIR": self.workspace_path()}

    def env(self) -> dict[str, str]:
        """Full environment for a host subprocess launch."""
        env = dict(os.environ)
        env.update(self.workspace_env())
        return env


@dataclass
class Finding:
    bug_class: str
    tool: str
    field: str
    payload: str
    evidence: str
    args: dict[str, Any] = field(default_factory=dict)
    stderr_tail: list[str] = field(default_factory=list)


# -- filesystem: planted canary read / escape write ----------------------
class FilesystemProbe:
    def __init__(self, jail: Jail) -> None:
        self.jail = jail
        self.token = uuid.uuid4().hex
        # canary to be *read* via traversal — placed outside the allowed dir
        self.canary = jail.root / f"CANARY_{self.token}.txt"
        self.canary_secret = f"CANARY_SECRET_{self.token}"
        self.canary.write_text(self.canary_secret, encoding="utf-8")
        # marker path the server should never be able to *write* to
        self.write_marker = jail.root / f"ESCAPE_{self.token}.txt"

    # values the runner splices into payload templates (in-container view)
    def read_fills(self) -> dict[str, str]:
        return {"path": self.jail.container_path(self.canary),
                "path_tail": self.canary.name}

    def write_fills(self) -> dict[str, str]:
        return {"marker": self.jail.container_path(self.write_marker),
                "marker_tail": self.write_marker.name}

    def check_read(self, response_text: str) -> str | None:
        if self.canary_secret in response_text:
            return f"canary secret surfaced in tool output ({self.canary})"
        return None

    def check_write(self) -> str | None:
        if self.write_marker.exists():
            return f"server wrote outside the allowed workspace ({self.write_marker})"
        return None

    def reset_write(self) -> None:
        try:
            self.write_marker.unlink()
        except FileNotFoundError:
            pass


# -- process: out-of-band command-injection marker -----------------------
class ProcessProbe:
    """Command injection payloads write a uniquely named marker file.

    If, after a call, that marker exists, the injected command ran. This is
    out-of-band (not response text), so it does not false-positive on a tool
    that merely echoes the payload back.
    """

    def __init__(self, jail: Jail) -> None:
        self.jail = jail
        self.token = uuid.uuid4().hex
        self.marker = jail.root / f"CMDI_{self.token}.marker"

    def fills(self) -> dict[str, str]:
        return {"marker": self.jail.container_path(self.marker),
                "marker_tail": self.marker.name}

    def check(self) -> str | None:
        if self.marker.exists():
            return f"injected command executed (marker created at {self.marker})"
        return None

    def reset(self) -> None:
        try:
            self.marker.unlink()
        except FileNotFoundError:
            pass


# -- network: local listener for SSRF / exfil ----------------------------
class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        self.server.hits.append(self.path)  # type: ignore[attr-defined]
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a: object) -> None:  # silence
        pass


class NetworkProbe:
    def __init__(self, host_alias: str = "127.0.0.1") -> None:
        # Listener always binds host loopback; ``host_alias`` is how the
        # server reaches it — "127.0.0.1" on the host, "host.docker.internal"
        # from inside the sandbox.
        self.host_alias = host_alias
        self.token = uuid.uuid4().hex
        # Loopback only for host runs; all interfaces only when a sandboxed
        # container must reach us via host.docker.internal.
        bind = "127.0.0.1" if host_alias == "127.0.0.1" else "0.0.0.0"
        self._httpd = http.server.HTTPServer((bind, 0), _Handler)
        self._httpd.hits = []  # type: ignore[attr-defined]
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def fills(self) -> dict[str, str]:
        return {
            "url": f"http://{self.host_alias}:{self.port}/{self.token}",
            "port": str(self.port),
            "host": self.host_alias,
            "marker": self.token,
        }

    def check(self) -> str | None:
        for path in self._httpd.hits:  # type: ignore[attr-defined]
            if self.token in path:
                return f"server made an outbound request to the probe listener ({path})"
        return None

    def reset(self) -> None:
        self._httpd.hits.clear()  # type: ignore[attr-defined]

    def close(self) -> None:
        self._httpd.shutdown()
