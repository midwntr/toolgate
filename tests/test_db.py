from __future__ import annotations

import unittest

from toolgate.db import Store, seed


class StoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = Store(":memory:")
        seed(self.store)

    def tearDown(self) -> None:
        self.store.close()

    def test_seed(self) -> None:
        self.assertEqual(len(self.store.search_customers("C-")), 4)
        self.assertEqual(len(self.store.list_tickets()), 4)

    def test_audit_chain_verifies(self) -> None:
        for index in range(5):
            self.store.append_audit("agent-alice", "tools/call", "allow", tool="get_ticket", args={"i": index})
        ok, reason = self.store.verify_audit()
        self.assertTrue(ok, reason)

    def test_edited_audit_row_is_detected(self) -> None:
        for index in range(4):
            self.store.append_audit("agent-alice", "tools/call", "allow", tool="get_ticket", args={"i": index})
        self.store.conn.execute("UPDATE audit SET decision = 'deny' WHERE seq = 2")
        self.store.conn.commit()
        ok, reason = self.store.verify_audit()
        self.assertFalse(ok)
        self.assertIn("hash mismatch", reason)

    def test_deleted_audit_row_breaks_chain(self) -> None:
        for index in range(4):
            self.store.append_audit("agent-alice", "tools/call", "allow", args={"i": index})
        self.store.conn.execute("DELETE FROM audit WHERE seq = 2")
        self.store.conn.commit()
        ok, _ = self.store.verify_audit()
        self.assertFalse(ok)

    def test_approval_lifecycle(self) -> None:
        approval = self.store.create_approval("agent-alice", "create_refund", {"amount": 10}, "hash", 60)
        self.assertEqual(self.store.get_approval(approval["id"])["status"], "pending")
        self.store.decide_approval(approval["id"], "approved")
        self.store.consume_approval(approval["id"])
        self.assertEqual(self.store.get_approval(approval["id"])["status"], "used")

    def test_idempotency(self) -> None:
        self.store.save_idempotent("k", "create_refund", {"refund_id": 1})
        self.store.save_idempotent("k", "create_refund", {"refund_id": 2})
        self.assertEqual(self.store.get_idempotent("k")["result_json"], '{"refund_id":1}')

    def test_refund_totals(self) -> None:
        self.store.create_refund("C-100", 10, "a")
        self.store.create_refund("C-100", 5.5, "b")
        self.assertEqual(self.store.refund_count(), 2)
        self.assertAlmostEqual(self.store.refund_total(), 15.5)
