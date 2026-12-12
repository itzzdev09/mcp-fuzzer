"""Turn a tool's JSON Schema into argument dicts for fuzzing.

Two jobs:
  1. ``baseline_args`` — a minimal *valid* argument set, so the server accepts
     the call and we actually reach the vulnerable code path instead of
     bouncing off input validation.
  2. ``inject`` — take baseline args and drop a payload string into each
     string-typed field in turn, yielding one candidate per (field, payload).
"""
from __future__ import annotations

from typing import Any, Iterator


_PLACEHOLDER = {
    "string": "x",
    "integer": 1,
    "number": 1.0,
    "boolean": True,
    "array": [],
    "object": {},
}


def _type_of(schema: dict[str, Any]) -> str:
    t = schema.get("type")
    if isinstance(t, list):
        t = next((x for x in t if x != "null"), "string")
    if not t:
        if "enum" in schema:
            return "enum"
        if "properties" in schema:
            return "object"
        return "string"
    return t


def baseline_args(input_schema: dict[str, Any]) -> dict[str, Any]:
    """Build a minimal valid argument object from an object schema."""
    props: dict[str, Any] = input_schema.get("properties", {}) or {}
    required = set(input_schema.get("required", []) or [])
    # If nothing is marked required, fuzz every declared property.
    targets = required or set(props)
    out: dict[str, Any] = {}
    for name in targets:
        out[name] = _example(props.get(name, {"type": "string"}))
    return out


def _example(schema: dict[str, Any]) -> Any:
    t = _type_of(schema)
    if t == "enum":
        vals = schema.get("enum") or ["x"]
        return vals[0]
    if t == "object":
        return baseline_args(schema)
    if t == "array":
        items = schema.get("items", {"type": "string"})
        return [_example(items)]
    return _PLACEHOLDER.get(t, "x")


def string_fields(input_schema: dict[str, Any], _prefix: str = "") -> list[str]:
    """Dotted paths of every string-typed field (recurses into objects)."""
    out: list[str] = []
    props: dict[str, Any] = input_schema.get("properties", {}) or {}
    for name, sub in props.items():
        path = f"{_prefix}{name}"
        t = _type_of(sub)
        if t == "string":
            out.append(path)
        elif t == "object":
            out.extend(string_fields(sub, f"{path}."))
    return out


def _set_path(obj: dict[str, Any], path: str, value: Any) -> None:
    parts = path.split(".")
    cur = obj
    for p in parts[:-1]:
        cur = cur.setdefault(p, {})
    cur[parts[-1]] = value


def inject(
    input_schema: dict[str, Any], payload_value: str
) -> Iterator[tuple[str, dict[str, Any]]]:
    """Yield (field_path, args) with ``payload_value`` in each string field."""
    fields = string_fields(input_schema)
    if not fields:
        # schema-less tool: try a few conventional arg names
        for name in ("path", "file", "command", "cmd", "url", "input", "query"):
            args = baseline_args(input_schema)
            args[name] = payload_value
            yield name, args
        return
    for field in fields:
        args = baseline_args(input_schema)
        _set_path(args, field, payload_value)
        yield field, args
