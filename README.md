# mcpfuzz

[![tests](https://github.com/itzzdev09/mcp-fuzzer/actions/workflows/tests.yml/badge.svg)](https://github.com/itzzdev09/mcp-fuzzer/actions/workflows/tests.yml)

**A fuzzer for [Model Context Protocol](https://modelcontextprotocol.io) (MCP)
servers that reports a bug only when it can prove it.** It attacks each tool, then
checks whether something really happened: a file was written, a planted secret was
read, a connection was made. Python 3.11+, no dependencies.

**[See a recorded run](https://itzzdev09.github.io/mcp-fuzzer/)** played back in
your browser.

![mcpfuzz showing two confirmed bugs with the payload and evidence for each](docs/results.png)

## Quick start

```bash
git clone https://github.com/itzzdev09/mcp-fuzzer && cd mcp-fuzzer
pip install .
mcpfuzz -- python examples/vulnerable_server.py
```

That fuzzes a bundled server that is broken on purpose, and finds one bug of each
kind:

```text
**4 confirmed:** 1 command injection, 1 path traversal write, 1 path traversal read, 1 ssrf.

## 1. command_injection in `run_command` (CVSS ~9.8)

- **Field:** `command`
- **Evidence:** injected command executed (marker created at .../CMDI_43864a38....marker)
```

Every finding comes with the exact `tools/call` request that reproduces it.

To install it for your own servers:

```bash
pip install git+https://github.com/itzzdev09/mcp-fuzzer@v0.1.1
mcpfuzz -- <the command that starts your server>
```

> It sends real attack payloads. Only fuzz servers you own or installed yourself,
> and use the [sandbox](#sandbox) for code you do not trust.

## What it finds

| Bug | Confirmed when |
|---|---|
| Command injection | the injected command creates a uniquely named **marker file** |
| Path traversal (read) | a **secret planted** outside the allowed folder comes back |
| Path traversal (write) | the server creates a file **outside the allowed folder** |
| SSRF | the server connects to a **listener** mcpfuzz runs, with a one-time token |

## Why it works this way

Scanners that search a server's reply for signs of an attack go wrong in both
directions. A tool that echoes your input looks hacked when nothing ran. A blind
injection that replies "ok" looks safe.

mcpfuzz checks the effect instead. Only the path traversal read check looks at the
reply, and it looks for the contents of the planted file, so echoing the request
back does not trigger it.

## How it works

1. **Set up.** The server starts in a throwaway directory with one `workspace/`
   folder it is meant to use. Secrets are planted outside that folder.
2. **Build valid calls.** Each tool's JSON Schema is used to build arguments it
   will accept. A payload then goes into each string field, including nested
   objects and lists.
3. **Watch.** After each call, mcpfuzz checks for the marker file, the secret, the
   stray file or the connection.
4. **Report.** You get one finding per vulnerable field, worst first, as Markdown,
   JSON or SARIF.

## Usage

```bash
mcpfuzz --list-tools -- python server.py                      # just list the tools
mcpfuzz --bug-class command_injection -- python server.py     # one kind of bug
mcpfuzz --format sarif --output mcpfuzz.sarif -- python server.py
mcpfuzz --url http://127.0.0.1:9077/mcp                       # Streamable HTTP server
```

| Option | Meaning |
|---|---|
| `--url URL` | fuzz a Streamable HTTP server on this machine instead of starting a command |
| `--header NAME:VALUE` | extra HTTP header, such as auth; repeatable |
| `--allow-remote` | with `--list-tools`, let `--url` use an address that is not local or private |
| `--bug-class NAME` | `command_injection`, `path_traversal_read`, `path_traversal_write` or `ssrf`; repeatable |
| `--format NAME` | `markdown` (default), `json` or `sarif` |
| `--output PATH` | write the report to a file |
| `--timeout SECONDS` | limit for one tool call (default 10) |
| `--startup-timeout SECONDS` | limit for the server to start (default 30, or 3 × `--timeout` if longer) |
| `--max-payloads N` | fewer payloads per bug, for a quick check |
| `--deep` | report every payload that worked, not one per field |

Exit codes: `0` clean, `1` findings, `2` could not run.

**HTTP servers must run on the same machine as mcpfuzz.** The marker files,
planted secrets and listener are all local, so a server elsewhere could not
trigger them and would look clean even if it is vulnerable. mcpfuzz stops with an
error (exit code 2) when the address belongs to another machine.

It cannot tell when a `localhost` port leads into a container or a tunnel. Do not
trust a clean result there; run mcpfuzz next to the server instead.

## Sandbox

By default the server runs directly on your machine, so a successful attack
touches your real files. `--sandbox` runs a stdio server inside Docker instead:

```bash
docker build -t mcpfuzz-sandbox:latest .
mcpfuzz --sandbox --mount "$PWD/examples:/app" -- python /app/vulnerable_server.py
```

The container has no Linux capabilities, a read-only filesystem, an unprivileged
user, and limits on processes, memory and CPU. Your code is mounted read-only.

It does keep network access, because the SSRF check needs to reach mcpfuzz on the
host. The sandbox protects your files; it does not stop a hostile server from
going online.

## Run it in CI

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v4
  - uses: itzzdev09/mcp-fuzzer@v0.1.1
    with:
      server-command: "python server.py"
  - uses: github/codeql-action/upload-sarif@v3
    if: always()
    with:
      sarif_file: mcpfuzz.sarif
```

| Input | Default | Meaning |
|---|---|---|
| `server-command` | none | command that starts a stdio server |
| `url` | none | HTTP server on the runner to fuzz instead |
| `format` | `sarif` | `markdown`, `json` or `sarif` |
| `output` | `mcpfuzz.sarif` | where to write the report |
| `bug-class` | all | limit to one kind of bug |
| `fail-on-findings` | `true` | fail the step when a bug is confirmed |
| `timeout` | `10` | seconds for one tool call |
| `startup-timeout` | `60` | seconds for the server to start |
| `sandbox`, `image`, `mount` | off | run in Docker; see the note below |
| `python-version` | `3.12` | Python to run mcpfuzz with |

**Known problem:** `sandbox: "true"` does not work on GitHub-hosted runners yet.
The container starts, but the server's first reply never arrives and the step
times out. The sandbox works locally with Docker Desktop on Windows. A hosted
runner is thrown away after each job, so the default is reasonable there, but do
not give that job secrets when you fuzz code you do not trust.

## Limits

- It finds the four bugs above and nothing else. Logic flaws and missing auth
  checks leave no side effect to watch for.
- It cannot tell intent. A tool that is meant to run any command or fetch any URL
  will be reported; you decide whether that is a bug.
- It tests one tool call at a time, not chains of calls.
- A tool without a schema is tried with a few common field names, such as `path`,
  `command` and `url`.
- A clean run means these payloads did not work. It is not proof of safety.

## Responsible use

- Only fuzz servers you own, or that you installed yourself from public source.
  **Never** point it at someone else's hosted server.
- Check every finding by hand before you report it.
- Report privately, through the project's `SECURITY.md` or a GitHub private
  advisory. Publish after a fix ships or 90 days pass.

## Roadmap

- [ ] Fix the sandbox on GitHub-hosted runners
- [ ] Syscall tracing inside the sandbox
- [ ] Coverage-guided inputs
- [ ] Origin header and auth checks for HTTP servers

## Development

```bash
pip install -e ".[dev]"
python -m pytest -q
```

[`examples/`](examples/) has two servers that are vulnerable on purpose, one stdio
and one HTTP. Do not expose them to a network.

## Related

[cryptomod](https://github.com/itzzdev09/crypto-codemod) finds crypto a quantum
computer will break. [modellock](https://github.com/itzzdev09/model-lockfile) pins
and scans Hugging Face models.

## License

[Apache-2.0](LICENSE)
