"""Command line: launch a server, fuzz it, print findings.

Example:
    python -m mcpfuzz --format markdown -- python examples/vulnerable_server.py
Everything after ``--`` is the command used to launch the MCP server.
"""
from __future__ import annotations

import argparse
import sys

from .payloads import BANKS
from .report import as_json, as_markdown, as_sarif
from .runner import Fuzzer, RunConfig
from .sandbox import SandboxConfig, docker_available


def parse_mount(spec: str) -> tuple[str, str] | None:
    """Split HOST:CONTAINER on the *last* colon.

    The container side is a POSIX path (no colon), while the host side may be
    a Windows path with a drive letter (``C:\\x``) — splitting on the first
    colon would cut at the drive letter.
    """
    host, _, cont = spec.rpartition(":")
    if not host or not cont.startswith("/"):
        return None
    return host, cont


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcpfuzz",
        description="Detection-first fuzzer for MCP servers.",
    )
    parser.add_argument("--format", choices=("markdown", "json", "sarif"),
                        default="markdown")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--bug-class", action="append", choices=list(BANKS),
                        help="limit to one or more bug classes (repeatable)")
    parser.add_argument("--max-payloads", type=int, default=None,
                        help="cap payloads per class (quick smoke runs)")
    parser.add_argument("--output", metavar="PATH",
                        help="write the report to PATH instead of stdout")
    parser.add_argument("--list-tools", action="store_true",
                        help="just list the server's tools and exit")
    sbx = parser.add_argument_group("sandbox (run the server in Docker)")
    sbx.add_argument("--sandbox", action="store_true",
                     help="launch the server inside a hardened container")
    sbx.add_argument("--image", default="mcpfuzz-sandbox:latest",
                     help="sandbox image (default: mcpfuzz-sandbox:latest)")
    sbx.add_argument("--network", default="bridge",
                     help="docker network for the sandbox (default: bridge)")
    sbx.add_argument("--mount", action="append", metavar="HOST:CONTAINER",
                     default=[], help="read-only bind mount (repeatable)")
    parser.add_argument("server", nargs=argparse.REMAINDER,
                        help="-- <command to launch the MCP server>")
    args = parser.parse_args(argv)

    command = args.server
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        parser.error("provide the server launch command after `--`")

    sandbox = None
    if args.sandbox:
        if not docker_available():
            print("error: --sandbox requires a running Docker daemon "
                  "(start Docker Desktop and retry).", file=sys.stderr)
            return 2
        mounts: list[tuple[str, str]] = []
        for m in args.mount:
            parsed = parse_mount(m)
            if parsed is None:
                parser.error(f"--mount must be HOST:CONTAINER, got {m!r}")
            mounts.append(parsed)
        sandbox = SandboxConfig(image=args.image, network=args.network, mounts=mounts)

    config = RunConfig(
        command=command,
        timeout=args.timeout,
        bug_classes=tuple(args.bug_class) if args.bug_class else tuple(BANKS),
        max_payloads_per_class=args.max_payloads,
        sandbox=sandbox,
    )
    fuzzer = Fuzzer(config)

    if args.list_tools:
        for t in fuzzer.list_tools():
            print(f"{t.name}\t{t.description[:70]}")
        return 0

    findings = fuzzer.run()
    if args.format == "json":
        out = as_json(findings)
    elif args.format == "sarif":
        out = as_sarif(findings)
    else:
        out = as_markdown(findings, command)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out + "\n")
    else:
        print(out)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
