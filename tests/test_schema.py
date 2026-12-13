from __future__ import annotations

import unittest

from toolgate.schema import SchemaError, validate

SCHEMA = {
    "type": "object",
    "properties": {
        "to": {"type": "string", "minLength": 3},
        "amount": {"type": "number", "minimum": 1, "maximum": 100},
        "status": {"type": "string", "enum": ["open", "closed"]},
    },
    "required": ["to"],
    "additionalProperties": False,
}


class SchemaTests(unittest.TestCase):
    def test_valid(self) -> None:
        validate({"to": "a@b.example", "amount": 5, "status": "open"}, SCHEMA)

    def test_missing_required(self) -> None:
        with self.assertRaises(SchemaError):
            validate({"amount": 5}, SCHEMA)

    def test_wrong_type(self) -> None:
        with self.assertRaises(SchemaError):
            validate({"to": 5}, SCHEMA)

    def test_boolean_is_not_number(self) -> None:
        with self.assertRaises(SchemaError):
            validate({"to": "abc", "amount": True}, SCHEMA)

    def test_bounds_and_enum(self) -> None:
        with self.assertRaises(SchemaError):
            validate({"to": "abc", "amount": 0}, SCHEMA)
        with self.assertRaises(SchemaError):
            validate({"to": "abc", "status": "pending"}, SCHEMA)

    def test_additional_properties(self) -> None:
        with self.assertRaises(SchemaError):
            validate({"to": "abc", "extra": 1}, SCHEMA)
