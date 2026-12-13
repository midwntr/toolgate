from __future__ import annotations

import unittest

from toolgate.db import Store, seed
from toolgate.policy import Policy


class PolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = Store(":memory:")
        seed(self.store)
        self.policy = Policy.from_file("policy/default.yaml")

    def tearDown(self) -> None:
        self.store.close()

    def test_default_deny_unknown_user(self) -> None:
        self.assertEqual(self.policy.check("nobody", "get_ticket", {"ticket_id": "T-1001"}, False, self.store).effect, "deny")

    def test_unlisted_tool_denied(self) -> None:
        self.assertEqual(self.policy.check("agent-alice", "list_refunds", {}, False, self.store).effect, "deny")
        self.assertFalse(self.policy.is_listed("agent-alice", "list_refunds"))

    def test_own_customer_scope(self) -> None:
        self.assertEqual(self.policy.check("agent-alice", "get_customer", {"customer_id": "C-100"}, False, self.store).effect, "allow")
        self.assertEqual(self.policy.check("agent-alice", "get_customer", {"customer_id": "C-200"}, False, self.store).effect, "deny")

    def test_refund_limits(self) -> None:
        self.assertEqual(self.policy.check("agent-alice", "create_refund", {"customer_id": "C-100", "amount": 10}, False, self.store).effect, "allow")
        self.assertEqual(self.policy.check("agent-alice", "create_refund", {"customer_id": "C-100", "amount": 40}, False, self.store).effect, "approval")
        self.assertEqual(self.policy.check("agent-alice", "create_refund", {"customer_id": "C-100", "amount": 500}, False, self.store).effect, "deny")

    def test_email_domain_and_taint(self) -> None:
        internal = {"to": "alice@acme.example", "subject": "s", "body": "b"}
        external = {"to": "x@evil.example", "subject": "s", "body": "b"}
        self.assertEqual(self.policy.check("agent-alice", "send_email", internal, False, self.store).effect, "allow")
        self.assertEqual(self.policy.check("agent-alice", "send_email", internal, True, self.store).effect, "approval")
        self.assertEqual(self.policy.check("agent-alice", "send_email", external, False, self.store).effect, "approval")

    def test_approver_is_conservative(self) -> None:
        self.assertTrue(self.policy.approver_decision("send_email", {"to": "a@acme.example"})[0])
        self.assertFalse(self.policy.approver_decision("send_email", {"to": "a@evil.example"})[0])
        self.assertTrue(self.policy.approver_decision("create_refund", {"amount": 40})[0])
        self.assertFalse(self.policy.approver_decision("create_refund", {"amount": 500})[0])

    def test_admin_wildcard(self) -> None:
        self.assertTrue(self.policy.is_listed("admin", "anything"))
