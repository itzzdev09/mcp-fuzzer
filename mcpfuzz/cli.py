"""Command line: point mcpfuzz at an MCP server, fuzz it, report findings.

Two ways to name the server:
    python -m mcpfuzz -- python server.py          # stdio: a launch command
    python -m mcpfuzz --url http://127.0.0.1:9000/mcp   # Streamable HTTP

Everything after ``--`` is the stdio launch command. Exit code is 1 when there
are findings, 0 when clean, 2 when the run could not start — so it fits CI.
"""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .payloads import BANKS
from .report import as_json, as_markdown, as_sarif
from .runner import Fuzzer, FuzzError, HttpConfig, RunConfig
from .sandbox import SandboxConfig, docker_available


def parse_mount(spec: str) -> tuple[str, str] | None:
    """Split HOST:CONTAINER on the last colon (the host side may be C:\\x)."""
    host, _, cont = spec.rpartition(":")
    if not host or not cont.startswith("/"):
        return None
    return host, cont


def parse_header(spec: str) -> tuple[str, str] | None:
    name, sep, value = spec.partition(":")
    if not sep or not name.strip():
        return None
    return name.strip(), value.strip()


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mcpfuzz", description="Detection-first fuzzer for MCP servers.",
        epilog="exit codes: 0 clean, 1 findings, 2 could not run")
    p.add_argument("--version", action="version", version=f"mcpfuzz {__version__}")
    p.add_argument("--url", metavar="URL",
                   help="fuzz a Streamable HTTP server on this machine instead of a "
                        "stdio command")
    p.add_argument("--header", action="append", metavar="NAME:VALUE", default=[],
                   help="extra HTTP header for --url (repeatable, e.g. auth)")
    p.add_argument("--allow-remote", action="store_true",
                   help="with --list-tools, permit a host that is not local or private "
                        "(you must own it); fuzzing always needs a server on this machine")
    p.add_argument("--format", choices=("markdown", "json", "sarif"), default="markdown")
    p.add_argument("--timeout", type=float, default=10.0,
                   help="seconds to wait for a single tool call (default 10)")
    p.add_argument("--startup-timeout", type=float, default=None,
                   help="seconds to wait for the initialize handshake "
                        "(default: max(30, 3x timeout); raise for cold sandboxes)")
    p.add_argument("--bug-class", action="append", choices=list(BANKS),
                   help="limit to one or more bug classes (repeatable)")
    p.add_argument("--max-payloads", type=int, default=None,
                   help="cap payloads per class (quick smoke runs)")
    p.add_argument("--deep", action="store_true",
                   help="report every firing payload, not just one per field")
    p.add_argument("--output", metavar="PATH",
                   help="write the report to PATH instead of stdout")
    p.add_argument("--list-tools", action="store_true",
                   help="just list the server's tools and exit")
    sbx = p.add_argument_group("sandbox (run a stdio server in Docker)")
    sbx.add_argument("--sandbox", action="store_true",
                     help="launch the server inside a hardened container")
    sbx.add_argument("--image", default="mcpfuzz-sandbox:latest",
                     help="sandbox image (default: mcpfuzz-sandbox:latest)")
    sbx.add_argument("--network", default="bridge",
                     help="docker network for the sandbox (default: bridge)")
    sbx.add_argument("--mount", action="append", metavar="HOST:CONTAINER", default=[],
                     help="read-only bind mount (repeatable)")
    p.add_argument("server", nargs=argparse.REMAINDER,
                   help="-- <command to launch the MCP server>")
    return p


def _config_from_args(args: argparse.Namespace, parser: argparse.ArgumentParser) -> RunConfig:
    http = None
    command: list[str] = []
    if args.url:
        headers = {}
        for h in args.header:
            parsed = parse_header(h)
            if parsed is None:
                parser.error(f"--header must be NAME:VALUE, got {h!r}")
            headers[parsed[0]] = parsed[1]
        http = HttpConfig(url=args.url, headers=headers, allow_remote=args.allow_remote)
        if args.sandbox:
            parser.error("--sandbox applies to a stdio command, not --url")
    else:
        command = args.server[1:] if args.server and args.server[0] == "--" else args.server
        if not command:
            parser.error("provide a server: a launch command after `--`, or --url")

    sandbox = None
    if args.sandbox:
        if not docker_available():
            parser.error("--sandbox requires a running Docker daemon "
                         "(start Docker Desktop and retry)")
        mounts = []
        for m in args.mount:
            parsed = parse_mount(m)
            if parsed is None:
                parser.error(f"--mount must be HOST:CONTAINER, got {m!r}")
            mounts.append(parsed)
        sandbox = SandboxConfig(image=args.image, network=args.network, mounts=mounts)

    return RunConfig(
        command=command, http=http,
        timeout=args.timeout, startup_timeout=args.startup_timeout,
        bug_classes=tuple(args.bug_class) if args.bug_class else tuple(BANKS),
        max_payloads_per_class=args.max_payloads, sandbox=sandbox, deep=args.deep)


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")  # odd tool names on legacy code pages
        except (AttributeError, ValueError):
            pass

    config = _config_from_args(args, parser)
    fuzzer = Fuzzer(config)
    target = [config.http.url] if config.http else config.command

    if args.list_tools:
        try:
            for t in fuzzer.list_tools():
                print(f"{t.name}\t{(t.description or '')[:70]}")
        except FuzzError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        return 0

    try:
        findings = fuzzer.run()
    except FuzzError as e:
        print(f"error: could not fuzz the server: {e}", file=sys.stderr)
        # Still emit an empty report so a CI step that uploads it does not break.
        _emit(args, _render(args.format, [], target), is_error=True)
        return 2
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 2

    _emit(args, _render(args.format, findings, target))
    return 1 if findings else 0


def _render(fmt: str, findings, target) -> str:
    if fmt == "json":
        return as_json(findings)
    if fmt == "sarif":
        return as_sarif(findings)
    return as_markdown(findings, target)


def _emit(args: argparse.Namespace, text: str, is_error: bool = False) -> None:
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        if is_error:
            print(f"wrote an empty {args.format} report to {args.output}", file=sys.stderr)
    else:
        print(text)


if __name__ == "__main__":
    sys.exit(main())
