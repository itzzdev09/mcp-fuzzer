"""mcpfuzz - a detection-first fuzzer for MCP servers.

Unlike response-grepping scanners, mcpfuzz confirms a finding only when an
out-of-band *side effect* fires: a marker file the injected command writes, a
canary secret read from outside the jail, a file written outside it, or an
outbound request to a listener it controls. Echoing a payload back is not a
finding. It drives stdio or Streamable-HTTP servers, and can run a stdio server
inside a hardened Docker sandbox.
"""

__version__ = "0.1.1"
