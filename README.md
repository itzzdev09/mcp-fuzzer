# mcpfuzz

A **detection-first** fuzzer for [Model Context Protocol](https://modelcontextprotocol.io)
servers. It confirms a bug only when it sees a real **out-of-band side effect** —
never by matching the server's response text. Standard library only, no deps.

**[See how it works](https://itzzdev09.github.io/mcp-fuzzer/)** — an interactive walkthrough of a real run.

## Why detection-first

Most MCP scanners decide a server is vulnerable by grepping its *reply*. That
gives false positives (a tool that echoes your payload back looks "vulnerable")
and false negatives (a blind injection returns nothing). mcpfuzz reports a
finding only when a side effect it controls actually fires:

| Bug class | Confirmed when |
|---|---|
| Command injection | the injected command writes a uniquely-named **marker file** that then exists |
| Path traversal (read) | a **canary secret** planted outside the allowed folder comes back in the output |
| Path traversal (write) | the server writes a file **outside the allowed workspace** |
| SSRF / outbound | the server connects to a **local listener** mcpfuzz owns, carrying a one-time token |

No side effect, no finding. That is the whole point — the false-positive rate
is near zero, so a finding is a real repro, not a guess.

## How it works

1. **Jail** — a stdio server is launched in a throwaway directory with one
   `workspace/` folder it is meant to touch; canaries live outside it. Pair it
   with `--sandbox` for a hardened container boundary.
2. **Schema-driven inputs** — each tool's JSON Schema builds a *valid* baseline
   argument set, then a payload is spliced into each string field (nested
   objects and array items included) so calls reach the vulnerable code instead
   of bouncing off validation.
3. **Probes** — filesystem, process and network probes hand the runner the exact
   canary / marker / URL to inject, then answer one question: did it fire?
4. **Report** — Markdown repro, JSON, or SARIF for GitHub code scanning. One
   confirmed repro per vulnerable field (`--deep` reports every firing payload).

## Install

```bash
pip install git+https://github.com/itzzdev09/mcp-fuzzer@v0.1.0
```

Python 3.11+.

## Use it

```bash
# list a server's tools
mcpfuzz --list-tools -- python examples/vulnerable_server.py

# full run against a stdio server, markdown report
mcpfuzz -- python examples/vulnerable_server.py

# a Streamable HTTP server
mcpfuzz --url http://127.0.0.1:9077/mcp

# one bug class, SARIF for CI
mcpfuzz --bug-class command_injection --format sarif -- <server launch cmd>
```

Everything after `--` is the command that launches a stdio server; `--url`
fuzzes an HTTP one instead. Exit code is `1` on findings, `0` when clean, `2`
when the run could not start — so it drops into CI. `--output PATH` writes the
report to a file.

HTTP targets must resolve to a loopback or private address unless you pass
`--allow-remote` (only fuzz servers you run). Add auth with `--header`:

```bash
mcpfuzz --url http://10.0.0.5/mcp --header "Authorization: Bearer $TOKEN"
```

## Docker sandbox

Without a sandbox the jail is a temp directory only; a server that escapes it
writes to your real filesystem. `--sandbox` launches the stdio server inside a
hardened container with the jail bind-mounted in, so the probes still observe
canaries while a real escape stays contained:

```bash
docker build -t mcpfuzz-sandbox:latest .

mcpfuzz --sandbox --mount "$PWD/examples:/app" \
  -- python /app/vulnerable_server.py
```

Container hardening: `--cap-drop ALL`, `--read-only` root fs (+ a small `/tmp`
tmpfs), `--security-opt no-new-privileges`, `--pids-limit`, `--memory`,
`--cpus`, and an unprivileged user. The container keeps a network so the SSRF
probe (on the host) is reachable at `host.docker.internal` — a real outbound
escape still shows up as a probe hit. A cold container is slow to answer the
first request, so the handshake has its own `--startup-timeout` (default 30s,
or 90s in the sample workflow). `--sandbox` needs a running Docker daemon.

## GitHub Action

```yaml
- uses: itzzdev09/mcp-fuzzer@v0.1.0
  with:
    # without sandbox, no mount is needed:
    server-command: "python server.py"
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: mcpfuzz.sarif
```

With `sandbox: "true"`, the server runs in the container, so mount its code in
and point at the container path:

```yaml
- uses: itzzdev09/mcp-fuzzer@v0.1.0
  with:
    server-command: "python /src/server.py"
    sandbox: "true"
    mount: "${{ github.workspace }}:/src"
```

Use `url:` instead of `server-command:` for an HTTP server. A ready-to-run
workflow that fuzzes the bundled example and uploads results to code scanning
is in [`.github/workflows/mcpfuzz.yml`](.github/workflows/mcpfuzz.yml).

## Try it

`examples/vulnerable_server.py` (stdio) and `examples/vulnerable_http_server.py`
(HTTP) are deliberately broken servers — command injection, path traversal and
SSRF. A full run surfaces one finding per bug.

## Responsible use

- Only fuzz servers you install yourself from public source, or that you own.
  **Never** point it at a hosted endpoint you do not control; `--url` refuses a
  non-local address unless you pass `--allow-remote`.
- Verify every finding by hand before reporting.
- Report privately via the repo's `SECURITY.md` or a GitHub private advisory;
  publish only after a fix ships or 90 days pass.

## Limits

- Detection covers the four side effects above. A bug with no observable side
  effect (pure logic flaws, auth bypass with no resource access) is out of scope.
- Inputs are schema-driven. A tool with no schema is fuzzed on a few
  conventional field names (`path`, `command`, `url`, …).
- It drives one server process; it does not model multi-step tool chains.

## Roadmap

- [x] Container sandbox (Docker) with a bind-mounted jail and runtime hardening
- [x] GitHub Action + sample workflow (SARIF → code scanning)
- [x] Streamable-HTTP transport (in addition to stdio)
- [x] Nested-object / array-item input injection
- [ ] Syscall tracing (seccomp/eBPF) inside the sandbox for a harder jail
- [ ] Coverage-guided input generation
- [ ] Origin-header / auth checks for the HTTP transport

## Development

```bash
pip install -e ".[dev]"
python -m pytest -q
```

Apache-2.0.
