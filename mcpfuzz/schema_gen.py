"""Turn a tool's JSON Schema into argument objects for fuzzing.

Two jobs:
  1. ``baseline_args`` — a minimal *valid* argument object, so the server
     accepts the call and we reach the vulnerable code instead of bouncing off
     input validation (required fields, enums, nested objects, array items).
  2. ``string_targets`` / ``build_args`` — the dotted path of every place a
     string can go (including inside objects and array items), and a baseline
     object with the payload spliced into one of those places.

Paths use ``.`` for object properties and ``[]`` for "the item of an array",
e.g. ``files[].path``.
"""
from __future__ import annotations

from typing import Any

_PLACEHOLDER: dict[str, Any] = {
    "string": "x", "integer": 1, "number": 1.0, "boolean": True,
    "array": [], "object": {}, "null": None,
}
# Field names worth trying when a tool declares no schema at all.
_SCHEMALESS = ("path", "file", "filename", "filepath", "command", "cmd",
               "url", "uri", "input", "query", "name", "arg", "args", "text")
_MAX_DEPTH = 6


def _type_of(schema: dict[str, Any]) -> str:
    t = schema.get("type")
    if isinstance(t, list):
        t = next((x for x in t if x != "null"), None)
    if t:
        return t
    if "enum" in schema:
        return "enum"
    for key in ("properties", "additionalProperties"):
        if key in schema:
            return "object"
    if "items" in schema:
        return "array"
    return "string"


def _resolve(schema: dict[str, Any]) -> dict[str, Any]:
    """Collapse a one-branch anyOf/oneOf/allOf so common wrappers still fuzz."""
    for key in ("anyOf", "oneOf", "allOf"):
        options = schema.get(key)
        if isinstance(options, list):
            concrete = [o for o in options if isinstance(o, dict)
                        and o.get("type") != "null"]
            if concrete:
                merged = {k: v for k, v in schema.items() if k != key}
                return {**concrete[0], **merged}
    return schema


def _example(schema: dict[str, Any], depth: int = 0) -> Any:
    schema = _resolve(schema)
    if "default" in schema:
        return schema["default"]
    if "const" in schema:
        return schema["const"]
    t = _type_of(schema)
    if t == "enum":
        vals = schema.get("enum") or ["x"]
        return next((v for v in vals if v is not None), "x")
    if depth >= _MAX_DEPTH:
        return "x"
    if t == "object":
        return baseline_args(schema, depth + 1)
    if t == "array":
        return [_example(schema.get("items", {"type": "string"}), depth + 1)]
    return _PLACEHOLDER.get(t, "x")


def baseline_args(schema: dict[str, Any], depth: int = 0) -> dict[str, Any]:
    schema = _resolve(schema)
    props: dict[str, Any] = schema.get("properties", {}) or {}
    required = set(schema.get("required", []) or [])
    # If nothing is marked required, fill every declared property so the payload
    # field is present; otherwise only what is required (plus the payload field,
    # added by build_args).
    targets = set(props) if not required else required & set(props) or required
    out: dict[str, Any] = {}
    for name in targets:
        out[name] = _example(props.get(name, {"type": "string"}), depth)
    return out


def string_targets(schema: dict[str, Any], _prefix: str = "", _depth: int = 0) -> list[str]:
    """Every place a string value can be placed, as a dotted/`[]` path."""
    if _depth >= _MAX_DEPTH:
        return []
    schema = _resolve(schema)
    out: list[str] = []
    t = _type_of(schema)
    if t == "object":
        props: dict[str, Any] = schema.get("properties", {}) or {}
        for name, sub in props.items():
            sub = _resolve(sub)
            child = f"{_prefix}{name}"
            st = _type_of(sub)
            if st == "object":
                out.extend(string_targets(sub, f"{child}.", _depth + 1))
            elif st == "array":
                out.extend(string_targets(sub, child, _depth + 1))
            elif _str_like(sub):
                out.append(child)
        if not props and not _prefix:
            out.extend(_SCHEMALESS)  # schemaless tool
    elif t == "array":
        items = _resolve(schema.get("items", {"type": "string"}))
        it = _type_of(items)
        base = f"{_prefix}[]"
        if it == "object":
            out.extend(string_targets(items, f"{base}.", _depth + 1))
        elif it == "array":
            out.extend(string_targets(items, base, _depth + 1))
        elif _str_like(items):
            out.append(base)
    elif _str_like(schema) and _prefix:
        out.append(_prefix)
    return out


def _str_like(schema: dict[str, Any]) -> bool:
    schema = _resolve(schema)
    if _type_of(schema) == "string":
        return True
    # enums made entirely of strings can carry a payload too
    enum = schema.get("enum")
    return bool(enum) and all(isinstance(v, str) for v in enum)


def build_args(schema: dict[str, Any], target: str, value: str) -> dict[str, Any]:
    """Baseline args with ``value`` placed at ``target`` (a string_targets path)."""
    args = baseline_args(schema)
    _place(args, target.split("."), value, schema)
    return args


def _place(obj: Any, parts: list[str], value: str, schema: dict[str, Any]) -> None:
    head = parts[0]
    array = head.endswith("[]")
    name = head[:-2] if array else head
    sub_schema = ((_resolve(schema).get("properties", {}) or {}).get(name, {})
                  if name else schema)
    if array:
        items = _resolve(sub_schema.get("items", {"type": "string"})) if name else \
            _resolve(schema.get("items", {"type": "string"}))
        container = obj.setdefault(name, [{}]) if name else obj
        if not container:
            container.append(_example(items))
        if len(parts) == 1:
            container[0] = value
        else:
            if not isinstance(container[0], dict):
                container[0] = {}
            _place(container[0], parts[1:], value, items)
    elif len(parts) == 1:
        obj[name] = value
    else:
        child = obj.setdefault(name, {})
        if not isinstance(child, dict):
            child = obj[name] = {}
        _place(child, parts[1:], value, _resolve(sub_schema))


# -- kept for backward compatibility ------------------------------------
def string_fields(schema: dict[str, Any], _prefix: str = "") -> list[str]:
    return [t for t in string_targets(schema) if "[]" not in t]


def inject(schema: dict[str, Any], payload_value: str):
    for target in string_targets(schema):
        yield target, build_args(schema, target, payload_value)
