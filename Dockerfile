# Sandbox image for fuzzing MCP servers. mcpfuzz runs on the HOST and launches
# the target server inside this container via `docker run -i`. The image only
# carries the runtimes MCP servers commonly need, not mcpfuzz itself.
FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends nodejs npm git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir uv

# Containment also comes from the flags mcpfuzz passes at run time
# (--cap-drop ALL, --read-only, --pids-limit, ...); see mcpfuzz/sandbox.py.
RUN useradd --create-home --uid 1000 runner
USER runner
WORKDIR /jail/workspace

# No ENTRYPOINT: the server launch command is supplied by `docker run`.
CMD ["python", "--version"]
