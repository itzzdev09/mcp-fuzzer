# Sandbox image for fuzzing MCP servers. mcpfuzz runs on the HOST and launches
# the target server inside this container via `docker run -i`. The image only
# needs the runtimes common MCP servers use (Python, Node) — not mcpfuzz itself.
FROM python:3.12-slim

# Node for npx-based MCP servers; keep the layer small and no recommends.
RUN apt-get update \
    && apt-get install -y --no-install-recommends nodejs npm \
    && rm -rf /var/lib/apt/lists/*

# A non-login, unprivileged user. Containment also comes from the runtime flags
# mcpfuzz passes (--cap-drop ALL, --read-only, --pids-limit, etc.).
RUN useradd --create-home --uid 1000 runner
USER runner
WORKDIR /jail/workspace

ENV PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

# No ENTRYPOINT: the server launch command is supplied by `docker run`.
CMD ["python", "--version"]
