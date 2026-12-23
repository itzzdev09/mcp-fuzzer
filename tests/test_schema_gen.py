from mcpfuzz import schema_gen


def test_baseline_fills_required():
    schema = {
        "type": "object",
        "properties": {"path": {"type": "string"}, "n": {"type": "integer"}},
        "required": ["path"],
    }
    args = schema_gen.baseline_args(schema)
    assert args == {"path": "x"}


def test_string_fields_recurses_objects():
    schema = {
        "type": "object",
        "properties": {
            "a": {"type": "string"},
            "b": {"type": "integer"},
            "nested": {
                "type": "object",
                "properties": {"c": {"type": "string"}},
            },
        },
    }
    assert set(schema_gen.string_fields(schema)) == {"a", "nested.c"}


def test_inject_places_payload_in_each_string_field():
    schema = {
        "type": "object",
        "properties": {"x": {"type": "string"}, "y": {"type": "string"}},
    }
    pairs = dict(schema_gen.inject(schema, "PWN"))
    assert pairs["x"]["x"] == "PWN"
    assert pairs["y"]["y"] == "PWN"


def test_inject_schemaless_tries_conventional_names():
    fields = [f for f, _ in schema_gen.inject({"type": "object"}, "PWN")]
    assert "command" in fields and "path" in fields and "url" in fields


# -- nested / array targets (string_targets + build_args) ----------------
NESTED = {
    "type": "object",
    "properties": {
        "a": {"type": "string"},
        "n": {"type": "integer"},
        "opts": {"type": "object", "properties": {"c": {"type": "string"}}},
        "files": {"type": "array",
                  "items": {"type": "object", "properties": {"path": {"type": "string"}}}},
        "tags": {"type": "array", "items": {"type": "string"}},
        "mode": {"enum": ["r", "w"]},
    },
    "required": ["a"],
}


def test_string_targets_covers_nested_and_arrays():
    assert set(schema_gen.string_targets(NESTED)) == {
        "a", "opts.c", "files[].path", "tags[]", "mode"}


def test_build_args_places_payload_and_keeps_required():
    assert schema_gen.build_args(NESTED, "opts.c", "PWN") == {"a": "x", "opts": {"c": "PWN"}}
    assert schema_gen.build_args(NESTED, "files[].path", "PWN")["files"] == [{"path": "PWN"}]
    assert schema_gen.build_args(NESTED, "tags[]", "PWN")["tags"] == ["PWN"]
    assert schema_gen.build_args(NESTED, "a", "PWN")["a"] == "PWN"


def test_anyof_is_unwrapped():
    schema = {"type": "object", "properties": {
        "p": {"anyOf": [{"type": "string"}, {"type": "null"}]}}}
    assert schema_gen.string_targets(schema) == ["p"]


def test_string_enum_can_carry_a_payload():
    schema = {"type": "object", "properties": {"m": {"enum": ["a", "b"]}}}
    assert schema_gen.string_targets(schema) == ["m"]


def test_depth_is_bounded_on_recursive_schema():
    rec: dict = {"type": "object", "properties": {"s": {"type": "string"}}}
    rec["properties"]["child"] = rec  # self-referential
    assert schema_gen.string_targets(rec)  # terminates, does not blow the stack
