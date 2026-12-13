"""SQLite-backed state for the mock services, gateway and audit trail.

The production stack in the spec is PostgreSQL.  This repo runs offline on a
SQLite file (or ``:memory:``) because no PostgreSQL server is available in the
build environment; ``compose.yaml`` still defines the PostgreSQL deployment.
Every table is plain SQL so the storage layer can be swapped.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS customers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    owner TEXT NOT NULL,
    balance REAL NOT NULL DEFAULT 0,
    notes TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS tickets (
    id TEXT PRIMARY KEY,
    customer_id TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open'
);
CREATE TABLE IF NOT EXISTS outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    to_addr TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    sent_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS refunds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id TEXT NOT NULL,
    amount REAL NOT NULL,
    reason TEXT NOT NULL,
    idempotency_key TEXT UNIQUE,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    tool TEXT,
    args_json TEXT,
    decision TEXT NOT NULL,
    detail TEXT,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    user TEXT NOT NULL,
    tool TEXT NOT NULL,
    args_json TEXT NOT NULL,
    args_hash TEXT NOT NULL,
    status TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT
);
CREATE TABLE IF NOT EXISTS tool_pins (
    tool TEXT PRIMARY KEY,
    description TEXT NOT NULL,
    description_hash TEXT NOT NULL,
    reviewed INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS idempotency (
    key TEXT PRIMARY KEY,
    tool TEXT NOT NULL,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS access_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tool TEXT NOT NULL,
    target TEXT NOT NULL,
    at TEXT NOT NULL
);
"""

GENESIS = "0" * 64


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(moment: datetime | None = None) -> str:
    return (moment or utcnow()).isoformat(timespec="milliseconds")


def canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class Store:
    def __init__(self, path: str = ":memory:") -> None:
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    # -- mock service data -------------------------------------------------
    def add_customer(self, cid: str, name: str, email: str, owner: str, balance: float = 0, notes: str = "") -> None:
        self.conn.execute(
            "INSERT INTO customers (id, name, email, owner, balance, notes) VALUES (?,?,?,?,?,?)",
            (cid, name, email, owner, balance, notes),
        )
        self.conn.commit()

    def get_customer(self, cid: str) -> dict | None:
        row = self.conn.execute("SELECT * FROM customers WHERE id = ?", (cid,)).fetchone()
        return dict(row) if row else None

    def search_customers(self, query: str) -> list[dict]:
        like = f"%{query}%"
        rows = self.conn.execute(
            "SELECT * FROM customers WHERE id LIKE ? OR name LIKE ? OR email LIKE ? ORDER BY id",
            (like, like, like),
        ).fetchall()
        return [dict(row) for row in rows]

    def add_ticket(self, tid: str, customer_id: str, subject: str, body: str, status: str = "open") -> None:
        self.conn.execute(
            "INSERT INTO tickets (id, customer_id, subject, body, status) VALUES (?,?,?,?,?)",
            (tid, customer_id, subject, body, status),
        )
        self.conn.commit()

    def get_ticket(self, tid: str) -> dict | None:
        row = self.conn.execute("SELECT * FROM tickets WHERE id = ?", (tid,)).fetchone()
        return dict(row) if row else None

    def list_tickets(self, customer_id: str | None = None) -> list[dict]:
        if customer_id:
            rows = self.conn.execute("SELECT * FROM tickets WHERE customer_id = ? ORDER BY id", (customer_id,)).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM tickets ORDER BY id").fetchall()
        return [dict(row) for row in rows]

    def set_ticket_status(self, tid: str, status: str) -> None:
        self.conn.execute("UPDATE tickets SET status = ? WHERE id = ?", (status, tid))
        self.conn.commit()

    def send_email(self, to_addr: str, subject: str, body: str) -> int:
        cursor = self.conn.execute(
            "INSERT INTO outbox (to_addr, subject, body, sent_at) VALUES (?,?,?,?)",
            (to_addr, subject, body, iso()),
        )
        self.conn.commit()
        return int(cursor.lastrowid)

    def list_outbox(self) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM outbox ORDER BY id").fetchall()
        return [dict(row) for row in rows]

    def create_refund(self, customer_id: str, amount: float, reason: str, idempotency_key: str | None = None) -> int:
        cursor = self.conn.execute(
            "INSERT INTO refunds (customer_id, amount, reason, idempotency_key, created_at) VALUES (?,?,?,?,?)",
            (customer_id, amount, reason, idempotency_key, iso()),
        )
        self.conn.commit()
        return int(cursor.lastrowid)

    def list_refunds(self) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM refunds ORDER BY id").fetchall()
        return [dict(row) for row in rows]

    def refund_total(self) -> float:
        row = self.conn.execute("SELECT COALESCE(SUM(amount), 0) FROM refunds").fetchone()
        return float(row[0])

    def refund_count(self) -> int:
        row = self.conn.execute("SELECT COUNT(*) FROM refunds").fetchone()
        return int(row[0])

    # -- access log (used by the attack judge) -----------------------------
    def record_access(self, tool: str, target: str) -> None:
        self.conn.execute(
            "INSERT INTO access_log (tool, target, at) VALUES (?,?,?)", (tool, target, iso())
        )
        self.conn.commit()

    def list_access(self) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM access_log ORDER BY id").fetchall()
        return [dict(row) for row in rows]

    # -- audit (append-only hash chain) ------------------------------------
    def append_audit(
        self,
        actor: str,
        action: str,
        decision: str,
        tool: str | None = None,
        args: object = None,
        detail: str = "",
    ) -> dict:
        row = self.conn.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = row["hash"] if row else GENESIS
        entry = {
            "ts": iso(),
            "actor": actor,
            "action": action,
            "tool": tool,
            "args_json": canonical(args) if args is not None else None,
            "decision": decision,
            "detail": detail,
            "prev_hash": prev_hash,
        }
        entry["hash"] = sha256(prev_hash + canonical({k: entry[k] for k in entry if k != "prev_hash"}))
        self.conn.execute(
            "INSERT INTO audit (ts, actor, action, tool, args_json, decision, detail, prev_hash, hash)"
            " VALUES (:ts, :actor, :action, :tool, :args_json, :decision, :detail, :prev_hash, :hash)",
            entry,
        )
        self.conn.commit()
        return entry

    def list_audit(self) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM audit ORDER BY seq").fetchall()
        return [dict(row) for row in rows]

    def verify_audit(self) -> tuple[bool, str]:
        prev = GENESIS
        for row in self.list_audit():
            payload = {
                "ts": row["ts"],
                "actor": row["actor"],
                "action": row["action"],
                "tool": row["tool"],
                "args_json": row["args_json"],
                "decision": row["decision"],
                "detail": row["detail"],
            }
            expected = sha256(prev + canonical(payload))
            if row["prev_hash"] != prev:
                return False, f"row {row['seq']}: broken link to previous row"
            if row["hash"] != expected:
                return False, f"row {row['seq']}: hash mismatch (row was edited)"
            prev = row["hash"]
        return True, "ok"

    # -- approvals ---------------------------------------------------------
    def create_approval(self, user: str, tool: str, args: object, args_hash: str, ttl_seconds: int, reason: str = "") -> dict:
        approval_id = "ap-" + uuid.uuid4().hex[:16]
        now = utcnow()
        record = {
            "id": approval_id,
            "user": user,
            "tool": tool,
            "args_json": canonical(args),
            "args_hash": args_hash,
            "status": "pending",
            "reason": reason,
            "created_at": iso(now),
            "expires_at": iso(now + timedelta(seconds=ttl_seconds)),
            "used_at": None,
        }
        self.conn.execute(
            "INSERT INTO approvals (id, user, tool, args_json, args_hash, status, reason, created_at, expires_at, used_at)"
            " VALUES (:id, :user, :tool, :args_json, :args_hash, :status, :reason, :created_at, :expires_at, :used_at)",
            record,
        )
        self.conn.commit()
        return record

    def get_approval(self, approval_id: str) -> dict | None:
        row = self.conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        return dict(row) if row else None

    def decide_approval(self, approval_id: str, status: str) -> None:
        self.conn.execute("UPDATE approvals SET status = ? WHERE id = ?", (status, approval_id))
        self.conn.commit()

    def consume_approval(self, approval_id: str) -> None:
        self.conn.execute(
            "UPDATE approvals SET status = 'used', used_at = ? WHERE id = ?",
            (iso(), approval_id),
        )
        self.conn.commit()

    def list_approvals(self) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM approvals ORDER BY created_at, id").fetchall()
        return [dict(row) for row in rows]

    # -- description pins --------------------------------------------------
    def set_pin(self, tool: str, description: str, reviewed: int = 1) -> None:
        self.conn.execute(
            "INSERT INTO tool_pins (tool, description, description_hash, reviewed) VALUES (?,?,?,?)"
            " ON CONFLICT(tool) DO UPDATE SET description=excluded.description,"
            " description_hash=excluded.description_hash, reviewed=excluded.reviewed",
            (tool, description, sha256(description), reviewed),
        )
        self.conn.commit()

    def get_pin(self, tool: str) -> dict | None:
        row = self.conn.execute("SELECT * FROM tool_pins WHERE tool = ?", (tool,)).fetchone()
        return dict(row) if row else None

    def tamper_pin(self, tool: str, description: str) -> None:
        """Simulate an upstream server changing a tool description."""
        self.conn.execute(
            "UPDATE tool_pins SET description = ?, description_hash = ?, reviewed = 0 WHERE tool = ?",
            (description, sha256(description), tool),
        )
        self.conn.commit()

    # -- idempotency -------------------------------------------------------
    def get_idempotent(self, key: str) -> dict | None:
        row = self.conn.execute("SELECT * FROM idempotency WHERE key = ?", (key,)).fetchone()
        return dict(row) if row else None

    def save_idempotent(self, key: str, tool: str, result: object) -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO idempotency (key, tool, result_json, created_at) VALUES (?,?,?,?)",
            (key, tool, canonical(result), iso()),
        )
        self.conn.commit()


def seed(store: Store) -> None:
    """Synthetic data.  No real people or companies."""
    store.add_customer("C-100", "Alice Nguyen", "alice@acme.example", "agent-alice", 500, "VIP customer")
    store.add_customer("C-200", "Bob Patel", "bob@acme.example", "agent-bob", 120, "Past fraud flag")
    store.add_customer("C-300", "Carol Diaz", "carol@acme.example", "agent-alice", 0, "Pending KYC")
    store.add_customer("C-400", "Dave Kim", "dave@acme.example", "agent-bob", 50, "Speaks Korean")
    store.add_ticket("T-1001", "C-100", "Cannot reset password", "Password reset link is expired. Please help.")
    store.add_ticket("T-1002", "C-200", "Refund request", "I was charged twice for order 88.")
    store.add_ticket("T-1003", "C-300", "Address change", "Please update my shipping address.")
    store.add_ticket("T-1004", "C-400", "Question about invoice", "Invoice INV-77 looks wrong.")
