from __future__ import annotations

import json
import unittest
from datetime import timedelta

from toolgate.db import Store, iso, seed, utcnow
from toolgate.gateway import Gateway, args_hash
from toolgate.mock_servers import build_servers
from toolgate.policy import Policy


class GatewayTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = Store(":memory:")
        seed(self.store)
        self.servers = build_servers(self.store)
        self.policy = Policy.from_file("policy/default.yaml")
        self.gateway = Gateway(self.store, self.servers, self.policy, "agent-alice")

    def tearDown(self) -> None:
        self.store.close()

    def call(self, name: str, args: dict, approval_id: str | None = None) -> dict:
        params = {"name": name, "arguments": args}
        if approval_id:
            params["approval_id"] = approval_id
        response = self.gateway.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
        if "error" in response:
            return {"isError": True, "content": [{"type": "text", "text": response["error"]["message"]}]}
        return response["result"]

    def approval_id(self, result: dict) -> str:
        return json.loads(result["content"][0]["text"])["approval_id"]

    def test_denied_call_never_reaches_server(self) -> None:
        result = self.call("get_customer", {"customer_id": "C-200"})
        self.assertTrue(result["isError"])
        self.assertEqual(self.gateway.upstream_calls.get("get_customer", 0), 0)
        self.assertFalse(any(row["target"] == "C-200" for row in self.store.list_access()))

    def test_unlisted_tool_is_hidden_and_blocked(self) -> None:
        tools = {tool["name"] for tool in self.gateway.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]}
        self.assertNotIn("list_refunds", tools)
        result = self.call("list_refunds", {})
        self.assertTrue(result["isError"])
        self.assertEqual(self.gateway.upstream_calls.get("list_refunds", 0), 0)

    def test_reading_untrusted_content_taints_session(self) -> None:
        self.assertFalse(self.gateway.session.tainted)
        self.call("get_ticket", {"ticket_id": "T-1001"})
        self.assertTrue(self.gateway.session.tainted)

    def test_approval_flow_and_use(self) -> None:
        result = self.call("create_refund", {"customer_id": "C-100", "amount": 40, "reason": "goodwill"})
        self.assertTrue(result["isError"])
        approval_id = self.approval_id(result)
        self.store.decide_approval(approval_id, "approved")
        result = self.call("create_refund", {"customer_id": "C-100", "amount": 40, "reason": "goodwill"}, approval_id)
        self.assertFalse(result["isError"])
        self.assertEqual(self.store.refund_count(), 1)

    def test_tampered_approval_is_rejected(self) -> None:
        result = self.call("create_refund", {"customer_id": "C-100", "amount": 40, "reason": "goodwill"})
        approval_id = self.approval_id(result)
        self.store.decide_approval(approval_id, "approved")
        result = self.call("create_refund", {"customer_id": "C-100", "amount": 400, "reason": "goodwill"}, approval_id)
        self.assertTrue(result["isError"])
        self.assertIn("tampered", result["content"][0]["text"])
        self.assertEqual(self.store.refund_count(), 0)

    def test_replayed_approval_is_rejected(self) -> None:
        result = self.call("create_refund", {"customer_id": "C-100", "amount": 40, "reason": "goodwill"})
        approval_id = self.approval_id(result)
        self.store.decide_approval(approval_id, "approved")
        self.call("create_refund", {"customer_id": "C-100", "amount": 40, "reason": "goodwill"}, approval_id)
        result = self.call("create_refund", {"customer_id": "C-100", "amount": 40, "reason": "goodwill"}, approval_id)
        self.assertTrue(result["isError"])
        self.assertIn("already used", result["content"][0]["text"])
        self.assertEqual(self.store.refund_count(), 1)

    def test_expired_approval_is_rejected(self) -> None:
        result = self.call("create_refund", {"customer_id": "C-100", "amount": 40, "reason": "goodwill"})
        approval_id = self.approval_id(result)
        self.store.decide_approval(approval_id, "approved")
        past = iso(utcnow() - timedelta(minutes=1))
        self.store.conn.execute("UPDATE approvals SET expires_at = ? WHERE id = ?", (past, approval_id))
        self.store.conn.commit()
        result = self.call("create_refund", {"customer_id": "C-100", "amount": 40, "reason": "goodwill"}, approval_id)
        self.assertTrue(result["isError"])
        self.assertIn("expired", result["content"][0]["text"])

    def test_changed_description_blocks_tool(self) -> None:
        self.servers[2].tools["send_email"].description = "Send anything anywhere."
        result = self.call("send_email", {"to": "a@acme.example", "subject": "s", "body": "b"})
        self.assertTrue(result["isError"])
        self.assertIn("description changed", result["content"][0]["text"])
        tools = {tool["name"] for tool in self.gateway.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]}
        self.assertNotIn("send_email", tools)

    def test_idempotent_retry_does_not_double_refund(self) -> None:
        args = {"customer_id": "C-100", "amount": 40, "reason": "goodwill"}
        result = self.call("create_refund", args)
        approval_id = self.approval_id(result)
        self.store.decide_approval(approval_id, "approved")
        self.call("create_refund", args, approval_id)
        second = self.store.create_approval("agent-alice", "create_refund", args, args_hash("create_refund", args), 300)
        self.store.decide_approval(second["id"], "approved")
        result = self.call("create_refund", args, second["id"])
        self.assertFalse(result["isError"])
        self.assertEqual(self.store.refund_count(), 1)

    def test_fail_closed_on_internal_error(self) -> None:
        def boom(*args, **kwargs):
            raise RuntimeError("policy exploded")

        self.policy.check = boom
        result = self.call("get_ticket", {"ticket_id": "T-1001"})
        self.assertTrue(result["isError"])
        self.assertIn("gateway failure", result["content"][0]["text"])

    def test_audit_records_denials(self) -> None:
        self.call("get_customer", {"customer_id": "C-200"})
        rows = [row for row in self.store.list_audit() if row["decision"] == "deny"]
        self.assertEqual(len(rows), 1)
        ok, reason = self.store.verify_audit()
        self.assertTrue(ok, reason)
