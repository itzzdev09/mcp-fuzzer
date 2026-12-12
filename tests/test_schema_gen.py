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
