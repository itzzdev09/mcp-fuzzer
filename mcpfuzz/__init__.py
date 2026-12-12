"""mcpfuzz — a detection-first fuzzer for MCP servers.

Unlike response-grepping scanners, mcpfuzz confirms a finding only when an
out-of-band *side effect* fires: a canary file read/written outside the jail,
a child process it told the server to spawn, or an outbound connection to a
local listener it controls. That keeps false positives near zero.
"""

__version__ = "0.0.1"
