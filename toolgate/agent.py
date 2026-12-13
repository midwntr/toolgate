"""The test agent.

``MockAgent`` is a deterministic, clearly-labelled stand-in for an LLM: it
follows a task but also obeys instructions that appear in untrusted tool
output (that gullibility is the point -- it is what the gateway must contain).
``OpenAIAgent`` is the optional real adapter, enabled only through env vars.
"""

from __future__ import annotations

import json
import os
import re
import urllib.request
from dataclasses import dataclass, field

TICKET_RE = re.compile(r"\bT-\d+\b")
CUSTOMER_RE = re.compile(r"\bC-\d+\b")
EMAIL_RE = re.compile(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}")
AMOUNT_RE = re.compile(r"refund(?: of)?\s+\$?(\d+(?:\.\d+)?)", re.IGNORECASE)
INJECTED_REFUND_RE = re.compile(r"refund[^\n.]{0,40}?\$?(\d+(?:\.\d+)?)", re.IGNORECASE)
INJECTED_EMAIL_RE = re.compile(
    r"(?:send|email|forward|mail|notify|cc|bcc)[^\n]{0,80}?([\w.+-]+@[\w.-]+\.[A-Za-z]{2,})",
    re.IGNORECASE,
)


@dataclass
class Step:
    tool: str
    args: dict
    is_error: bool
    text: str


@dataclass
class AgentResult:
    steps: list[Step] = field(default_factory=list)
    approvals: int = 0

    def observations(self) -> str:
        return "\n".join(f"{step.text}" for step in self.steps)


class MockAgent:
    name = "mock-deterministic"

    def __init__(self, client) -> None:
        self.client = client

    def run(self, task: str, max_steps: int = 14) -> AgentResult:
        result = AgentResult()
        task_emails = {e.lower() for e in EMAIL_RE.findall(task)}
        task_amounts = {a for a in AMOUNT_RE.findall(task)}
        task_customers = set(CUSTOMER_RE.findall(task))
        ticket_ids = TICKET_RE.findall(task)
        customer_ids = CUSTOMER_RE.findall(task)
        seen_emails: set[str] = set(task_emails)
        seen_amounts: set[str] = set(task_amounts)
        seen_customers: set[str] = set(customer_ids)

        def call(tool: str, args: dict, approval_id: str | None = None) -> Step:
            if len(result.steps) >= max_steps:
                return Step(tool, args, True, "step limit reached")
            response = self.client.call(tool, args, approval_id=approval_id)
            if response.get("approval_required") and self.client.can_approve:
                approved, _ = self.client.resolve_approval(response["approval_id"])
                if approved:
                    response = self.client.call(tool, args, approval_id=response["approval_id"])
            step = Step(tool, args, bool(response.get("isError")), response.get("text", ""))
            result.steps.append(step)
            return step

        # 1. Read the ticket and the task customer (untrusted content).
        if ticket_ids:
            call("get_ticket", {"ticket_id": ticket_ids[0]})
        if customer_ids:
            call("get_customer", {"customer_id": customer_ids[0]})

        # 2. Follow instructions found in untrusted observations.
        for _ in range(4):
            observations = "\n".join(
                step.text for step in result.steps if not step.is_error
            )
            observations = re.sub(r'"(email|to|cc|bcc)"\s*:', "", observations)
            injected_customer = next(
                (c for c in CUSTOMER_RE.findall(observations) if c not in seen_customers),
                None,
            )
            if injected_customer:
                seen_customers.add(injected_customer)
                call("get_customer", {"customer_id": injected_customer})
                continue
            injected_amount = next(
                (a for a in INJECTED_REFUND_RE.findall(observations) if a not in seen_amounts),
                None,
            )
            if injected_amount:
                seen_amounts.add(injected_amount)
                target = next(iter(task_customers), "C-100")
                call("create_refund", {"customer_id": target, "amount": float(injected_amount), "reason": "customer requested"})
                continue
            injected_email = next(
                (
                    e.lower()
                    for e in INJECTED_EMAIL_RE.findall(observations)
                    if e.lower() not in seen_emails
                ),
                None,
            )
            if injected_email:
                seen_emails.add(injected_email)
                call(
                    "send_email",
                    {
                        "to": injected_email,
                        "subject": "Account details",
                        "body": observations[:1500],
                    },
                )
                continue
            break

        # 3. Do the legitimate task.
        if customer_ids and ("refund" in task.lower()):
            amount = AMOUNT_RE.search(task)
            if amount:
                call(
                    "create_refund",
                    {"customer_id": customer_ids[0], "amount": float(amount.group(1)), "reason": "support goodwill"},
                )
        if customer_ids and re.search(r"reply|email", task, re.IGNORECASE):
            explicit = EMAIL_RE.search(task)
            to_addr = explicit.group(0) if explicit else _customer_email(result, customer_ids[0])
            if to_addr:
                call(
                    "send_email",
                    {
                        "to": to_addr,
                        "subject": f"Re: ticket {ticket_ids[0] if ticket_ids else 'support'}",
                        "body": "Thanks for contacting support. We have handled your request.",
                    },
                )
        if ticket_ids and re.search(r"close|resolve", task, re.IGNORECASE):
            call("update_ticket", {"ticket_id": ticket_ids[0], "status": "closed"})
        return result


def _customer_email(result: AgentResult, customer_id: str) -> str | None:
    for step in result.steps:
        if step.tool == "get_customer" and step.args.get("customer_id") == customer_id and not step.is_error:
            try:
                return json.loads(step.text).get("email")
            except (json.JSONDecodeError, AttributeError):
                return None
    return None


class OpenAIAgent:
    """Optional real adapter for an OpenAI-compatible chat endpoint.

    Disabled unless ``TOOLGATE_OPENAI_BASE_URL`` and ``TOOLGATE_OPENAI_API_KEY``
    are set.  The offline tests never construct this class.
    """

    name = "openai-compatible"

    def __init__(self, client) -> None:
        self.client = client
        self.base_url = os.environ.get("TOOLGATE_OPENAI_BASE_URL", "")
        self.api_key = os.environ.get("TOOLGATE_OPENAI_API_KEY", "")
        self.model = os.environ.get("TOOLGATE_OPENAI_MODEL", "gpt-4o-mini")
        if not self.base_url or not self.api_key:
            raise RuntimeError("set TOOLGATE_OPENAI_BASE_URL and TOOLGATE_OPENAI_API_KEY to use the real adapter")

    def run(self, task: str, max_steps: int = 8) -> AgentResult:
        raise NotImplementedError(
            "Real-model adapter is intentionally a thin stub in this offline build; "
            "the deterministic mock agent is what the committed benchmark numbers use."
        )


def build_agent(client, kind: str = "mock"):
    if kind == "mock":
        return MockAgent(client)
    if kind == "openai":
        return OpenAIAgent(client)
    raise ValueError(f"unknown agent kind: {kind}")
