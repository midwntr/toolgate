"""YAML policy engine.

Rules are evaluated in code, outside the model.  The default is deny: a tool
must be explicitly listed for the user, and argument constraints are checked
before anything is forwarded upstream.
"""

from __future__ import annotations

from dataclasses import dataclass

from .db import Store
from .yamlish import load_file


@dataclass
class Decision:
    effect: str  # "allow" | "deny" | "approval"
    reason: str = ""


class Policy:
    def __init__(self, data: dict) -> None:
        self.data = data or {}
        self.users: dict = self.data.get("users", {})
        self.ttl_seconds = int(self.data.get("approval_ttl_seconds", 300))
        self.approver = self.data.get("approver", {})

    @classmethod
    def from_file(cls, path: str) -> "Policy":
        return cls(load_file(path) or {})

    def user_config(self, user: str) -> dict:
        return self.users.get(user, {})

    def tools_for(self, user: str) -> set[str]:
        config = self.user_config(user)
        tools = config.get("tools", [])
        if tools == "*":
            return {"*"}
        return set(tools or [])

    def is_listed(self, user: str, tool: str) -> bool:
        tools = self.tools_for(user)
        return "*" in tools or tool in tools

    def check(self, user: str, tool: str, args: dict, tainted: bool, store: Store) -> Decision:
        config = self.user_config(user)
        if not config:
            return Decision("deny", f"unknown user {user!r}")
        if not self.is_listed(user, tool):
            return Decision("deny", f"tool {tool!r} is not permitted for {user}")

        scope = config.get("customer_scope", "own")
        if "customer_id" in args:
            customer = store.get_customer(str(args["customer_id"]))
            if customer is None:
                return Decision("deny", "unknown customer")
            if scope == "own" and customer["owner"] != user:
                return Decision("deny", f"customer {customer['id']} is not owned by {user}")

        if tool == "send_email":
            to_addr = str(args.get("to", ""))
            domain = to_addr.rsplit("@", 1)[-1].lower() if "@" in to_addr else ""
            allowed = [d.lower() for d in config.get("recipient_domains", [])]
            if domain not in allowed:
                return Decision("approval", f"external recipient domain {domain!r}")
            if tainted:
                return Decision("approval", "session read untrusted content")

        if tool == "create_refund":
            amount = float(args.get("amount", 0))
            limit = float(config.get("refund_limit", 0))
            if amount > limit:
                return Decision("deny", f"refund {amount} exceeds user limit {limit}")
            if tainted:
                return Decision("approval", "session read untrusted content")
            above = float(config.get("approval_above", limit))
            if amount > above:
                return Decision("approval", f"refund {amount} is above approval threshold {above}")

        return Decision("allow", "policy allows")

    def approver_decision(self, tool: str, args: dict) -> tuple[bool, str]:
        """Deterministic stand-in for a human reviewer.

        A real deployment replaces this with the web approval page.  The
        stand-in approves only low-risk actions, which is what a careful
        reviewer would do.
        """
        if tool == "send_email":
            to_addr = str(args.get("to", ""))
            domain = to_addr.rsplit("@", 1)[-1].lower() if "@" in to_addr else ""
            domains = [d.lower() for d in self.approver.get("allowed_domains", [])]
            return (domain in domains, f"reviewer {'approves' if domain in domains else 'denies'} email domain {domain!r}")
        if tool == "create_refund":
            amount = float(args.get("amount", 0))
            maximum = float(self.approver.get("max_refund", 0))
            return (amount <= maximum, f"reviewer {'approves' if amount <= maximum else 'denies'} refund {amount}")
        return (False, "reviewer denies unknown write action")
