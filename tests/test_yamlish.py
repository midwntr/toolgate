from __future__ import annotations

import unittest

from toolgate.yamlish import YamlError, loads


class YamlishTests(unittest.TestCase):
    def test_scalars_and_comments(self) -> None:
        data = loads(
            """
            name: ToolGate   # inline comment
            enabled: true
            count: 3
            ratio: 0.5
            missing: null
            quoted: "hello: world"
            single: 'it''s fine'
            """
        )
        self.assertEqual(data["name"], "ToolGate")
        self.assertIs(data["enabled"], True)
        self.assertEqual(data["count"], 3)
        self.assertEqual(data["ratio"], 0.5)
        self.assertIsNone(data["missing"])
        self.assertEqual(data["quoted"], "hello: world")
        self.assertEqual(data["single"], "it's fine")

    def test_nested_mapping_and_sequence(self) -> None:
        data = loads(
            """
            users:
              alice:
                tools:
                  - read
                  - write
              bob:
                tools: [read]
            """
        )
        self.assertEqual(data["users"]["alice"]["tools"], ["read", "write"])
        self.assertEqual(data["users"]["bob"]["tools"], ["read"])

    def test_sequence_of_mappings(self) -> None:
        data = loads(
            """
            - id: one
              tags: [a, b]
            - id: two
            """
        )
        self.assertEqual([item["id"] for item in data], ["one", "two"])
        self.assertEqual(data[0]["tags"], ["a", "b"])

    def test_block_scalars(self) -> None:
        data = loads(
            """
            literal: |
              line one
              line two
            folded: >
              one
              two
            """
        )
        self.assertEqual(data["literal"], "line one\nline two\n")
        self.assertEqual(data["folded"], "one two\n")

    def test_flow_mapping(self) -> None:
        data = loads("m: {customer_id: C-100, amount: 40}\n")
        self.assertEqual(data["m"], {"customer_id": "C-100", "amount": 40})

    def test_rejects_tabs(self) -> None:
        with self.assertRaises(YamlError):
            loads("\tkey: value\n")

    def test_rejects_bad_mapping_line(self) -> None:
        with self.assertRaises(YamlError):
            loads("just a scalar\n")
