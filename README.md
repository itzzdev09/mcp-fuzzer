# mcpfuzz

A **detection-first** fuzzer for [Model Context Protocol](https://modelcontextprotocol.io) servers.

Most open-source MCP scanners decide whether a server is vulnerable by
pattern-matching the server's *response text*. That produces false positives
(a tool that echoes your payload back looks "vulnerable") and false negatives
(a blind injection returns nothing). `mcpfuzz` instead reports a finding only
when it observes a real **out-of-band side effect**:

| Bug class | How it is confirmed |
|---|---|
| Command injection | the injected command writes a uniquely-named **marker file** that then exists on disk |
| Path traversal (read) | a **canary secret** planted outside the allowed folder surfaces in tool output |
| Path traversal (write) | the server writes a file **outside the allowed workspace** |
| SSRF / outbound | the server connects to a **local listener** mcpfuzz controls, carrying a one-time token |

If no side effect fires, nothing is reported. That is the whole point.

## How it works

1. **Jail** — the server is launched as a subprocess in a throwaway working
   directory with one `workspace/` folder it is meant to touch. Canaries live
   outside it. (On a real engagement, pair this with a container — see Roadmap.)
2. **Schema-driven inputs** — each tool's JSON Schema is read to build a
   *valid* baseline argument set, then a payload is spliced into each
   string-typed field so calls reach the vulnerable code path instead of
   bouncing off validation.
3. **Probes** — filesystem, process and network probes hand the runner the
   exact canary/marker/URL to inject, then answer one question: did it fire?
4. **Report** — Markdown repro, JSON, or SARIF (for CI / GitHub code scanning).

## Install

```bash
pip install -e .
```

No runtime dependencies (standard library only).

## Usage

```bash
# list a server's tools
python -m mcpfuzz --list-tools -- python examples/vulnerable_server.py

# full run, markdown report
python -m mcpfuzz --format markdown -- python examples/vulnerable_server.py

# one bug class, SARIF for CI
python -m mcpfuzz --bug-class command_injection --format sarif -- <server launch cmd>
```

Everything after `--` is the command that launches the MCP server. Exit code
is `1` when findings exist, `0` otherwise — so it drops into CI directly.
`--output PATH` writes the report to a file instead of stdout.

## Docker sandbox

Without a sandbox the jail is host-level only (a temp dir); a server that
escapes it writes to your real filesystem. `--sandbox` instead launches the
server inside a hardened container and bind-mounts the jail in, so the probes
still observe canaries while a real escape stays contained:

```bash
docker build -t mcpfuzz-sandbox:latest .

# the server script is mounted read-only; markers/canaries land in the jail
python -m mcpfuzz --sandbox \
  --mount "$PWD/examples:/app" \
  -- python /app/vulnerable_server.py
```

Container hardening: `--cap-drop ALL`, `--read-only` root fs (+ small `/tmp`
tmpfs), `--security-opt no-new-privileges`, `--pids-limit`, `--memory`,
`--cpus`. The server still gets a network so the SSRF probe (on the host) is
reachable at `host.docker.internal` — a real outbound escape shows up as a
probe hit. `--sandbox` needs a running Docker daemon or it errors out.

## GitHub Action

[`action.yml`](action.yml) is a composite action; it installs mcpfuzz, builds
the sandbox image, fuzzes your server and writes SARIF. Minimal use:

```yaml
- uses: itzzdev09/mcp-fuzzer@main
  with:
    server-command: "python server.py"
    sandbox: "true"
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: mcpfuzz.sarif
```

A ready-to-run workflow that fuzzes the bundled example and uploads results to
code scanning is in [`.github/workflows/mcpfuzz.yml`](.github/workflows/mcpfuzz.yml).

## Try it

`examples/vulnerable_server.py` is a deliberately broken server (command
injection, path traversal, SSRF). A full run against it should surface a
finding for each.

## Responsible use

- Only fuzz servers you install yourself from public source, or that you own.
  **Never** point it at a hosted endpoint you do not control.
- Verify every finding by hand before reporting.
- Report privately via the repo's `SECURITY.md` or GitHub private advisory;
  publish only after a fix ships or 90 days pass.

## Roadmap

- [x] Container sandbox (Docker) with a bind-mounted jail and runtime hardening
- [x] GitHub Action + sample workflow (SARIF → code scanning)
- [ ] Syscall tracing (seccomp/eBPF) inside the sandbox for a harder jail
- [ ] Coverage-guided input generation (V8 for Node, `coverage.py` for Python)
- [ ] LLM-assisted baseline args from tool descriptions (get past validation)
- [ ] Origin-header / auth checks for HTTP+SSE and Streamable-HTTP transports
- [ ] GitHub Action wrapper

## License

Apache-2.0.
