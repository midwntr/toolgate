"""A small JSON Schema subset validator (no third-party dependency)."""

from __future__ import annotations

import re

_TYPES = {
    "object": dict,
    "array": list,
    "string": str,
    "boolean": bool,
    "number": (int, float),
    "integer": int,
}


class SchemaError(ValueError):
    pass


def validate(instance: object, schema: dict, path: str = "$") -> None:
    """Raise :class:`SchemaError` when *instance* does not match *schema*."""
    if not isinstance(schema, dict):
        raise SchemaError(f"{path}: schema must be an object")

    expected = schema.get("type")
    if expected:
        if expected == "null":
            if instance is not None:
                raise SchemaError(f"{path}: expected null")
        else:
            python_type = _TYPES.get(expected)
            if python_type is None:
                raise SchemaError(f"{path}: unsupported schema type {expected!r}")
            if expected == "boolean":
                ok = isinstance(instance, bool)
            elif expected == "integer":
                ok = isinstance(instance, int) and not isinstance(instance, bool)
            elif expected == "number":
                ok = isinstance(instance, (int, float)) and not isinstance(instance, bool)
            else:
                ok = isinstance(instance, python_type)
            if not ok:
                raise SchemaError(f"{path}: expected {expected}")

    if "enum" in schema and instance not in schema["enum"]:
        raise SchemaError(f"{path}: expected one of {schema['enum']!r}")

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            raise SchemaError(f"{path}: shorter than {schema['minLength']}")
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            raise SchemaError(f"{path}: longer than {schema['maxLength']}")
        if "pattern" in schema and re.search(schema["pattern"], instance) is None:
            raise SchemaError(f"{path}: does not match {schema['pattern']!r}")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            raise SchemaError(f"{path}: below minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            raise SchemaError(f"{path}: above maximum {schema['maximum']}")

    if isinstance(instance, dict):
        properties = schema.get("properties", {})
        for name in schema.get("required", []):
            if name not in instance:
                raise SchemaError(f"{path}.{name}: required")
        additional = schema.get("additionalProperties", True)
        for name, value in instance.items():
            if name in properties:
                validate(value, properties[name], f"{path}.{name}")
            elif additional is False:
                raise SchemaError(f"{path}.{name}: unexpected property")
            elif isinstance(additional, dict):
                validate(value, additional, f"{path}.{name}")

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            raise SchemaError(f"{path}: fewer than {schema['minItems']} items")
        if "items" in schema:
            for index, item in enumerate(instance):
                validate(item, schema["items"], f"{path}[{index}]")
