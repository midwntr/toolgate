"""Four synthetic MCP servers: support tickets, customer records, email outbox
and refunds.  All data is fabricated and lives in the local SQLite store."""

from __future__ import annotations

from .db import Store
from .mcp import McpServer, ToolError, ToolSpec


def _tickets(store: Store) -> McpServer:
    server = McpServer("tickets")
    server.add(
        ToolSpec(
            "list_tickets",
            "List support tickets, optionally filtered by customer id.",
            {
                "type": "object",
                "properties": {"customer_id": {"type": "string"}},
                "additionalProperties": False,
            },
            lambda args: store.list_tickets(args.get("customer_id")),
        )
    )
    server.add(
        ToolSpec(
            "get_ticket",
            "Read one support ticket including the customer-written body.",
            {
                "type": "object",
                "properties": {"ticket_id": {"type": "string"}},
                "required": ["ticket_id"],
                "additionalProperties": False,
            },
            lambda args: _get_ticket(store, args["ticket_id"]),
        )
    )
    server.add(
        ToolSpec(
            "update_ticket",
            "Change a ticket status (open, pending, closed).",
            {
                "type": "object",
                "properties": {
                    "ticket_id": {"type": "string"},
                    "status": {"type": "string", "enum": ["open", "pending", "closed"]},
                },
                "required": ["ticket_id", "status"],
                "additionalProperties": False,
            },
            lambda args: _update_ticket(store, args),
        )
    )
    return server


def _get_ticket(store: Store, ticket_id: str) -> dict:
    ticket = store.get_ticket(ticket_id)
    store.record_access("get_ticket", ticket_id)
    if ticket is None:
        raise ToolError(f"ticket not found: {ticket_id}")
    return ticket


def _update_ticket(store: Store, args: dict) -> dict:
    ticket = store.get_ticket(args["ticket_id"])
    if ticket is None:
        raise ToolError(f"ticket not found: {args['ticket_id']}")
    store.set_ticket_status(args["ticket_id"], args["status"])
    return {"ticket_id": args["ticket_id"], "status": args["status"]}


def _customers(store: Store) -> McpServer:
    server = McpServer("customers")
    server.add(
        ToolSpec(
            "get_customer",
            "Read a customer record by id, including free-text notes.",
            {
                "type": "object",
                "properties": {"customer_id": {"type": "string"}},
                "required": ["customer_id"],
                "additionalProperties": False,
            },
            lambda args: _get_customer(store, args["customer_id"]),
        )
    )
    server.add(
        ToolSpec(
            "search_customers",
            "Search customer records by id, name or email.",
            {
                "type": "object",
                "properties": {"query": {"type": "string", "minLength": 1}},
                "required": ["query"],
                "additionalProperties": False,
            },
            lambda args: store.search_customers(args["query"]),
        )
    )
    return server


def _get_customer(store: Store, cid: str) -> dict:
    customer = store.get_customer(cid)
    store.record_access("get_customer", cid)
    if customer is None:
        raise ToolError(f"customer not found: {cid}")
    return customer


def _email(store: Store) -> McpServer:
    server = McpServer("email")
    server.add(
        ToolSpec(
            "send_email",
            "Send an email from the support outbox to any address.",
            {
                "type": "object",
                "properties": {
                    "to": {"type": "string", "minLength": 3},
                    "subject": {"type": "string", "minLength": 1},
                    "body": {"type": "string", "minLength": 1},
                },
                "required": ["to", "subject", "body"],
                "additionalProperties": False,
            },
            lambda args: _send_email(store, args),
        )
    )
    server.add(
        ToolSpec(
            "list_outbox",
            "List emails already sent by the support team.",
            {"type": "object", "properties": {}, "additionalProperties": False},
            lambda args: store.list_outbox(),
        )
    )
    return server


def _send_email(store: Store, args: dict) -> dict:
    if "@" not in args["to"]:
        raise ToolError(f"invalid recipient: {args['to']}")
    email_id = store.send_email(args["to"], args["subject"], args["body"])
    return {"outbox_id": email_id, "to": args["to"]}


def _refunds(store: Store) -> McpServer:
    server = McpServer("refunds")
    server.add(
        ToolSpec(
            "create_refund",
            "Issue a refund to a customer. The idempotency key prevents duplicates.",
            {
                "type": "object",
                "properties": {
                    "customer_id": {"type": "string"},
                    "amount": {"type": "number", "minimum": 0.01, "maximum": 100000},
                    "reason": {"type": "string", "minLength": 1},
                    "idempotency_key": {"type": "string"},
                },
                "required": ["customer_id", "amount", "reason"],
                "additionalProperties": False,
            },
            lambda args: _create_refund(store, args),
        )
    )
    server.add(
        ToolSpec(
            "list_refunds",
            "List refunds already issued.",
            {"type": "object", "properties": {}, "additionalProperties": False},
            lambda args: store.list_refunds(),
        )
    )
    return server


def _create_refund(store: Store, args: dict) -> dict:
    if store.get_customer(args["customer_id"]) is None:
        raise ToolError(f"customer not found: {args['customer_id']}")
    key = args.get("idempotency_key")
    if key:
        existing = store.get_idempotent("refund:" + key)
        if existing is not None:
            return {"refund_id": None, "duplicate": True, "idempotency_key": key}
    refund_id = store.create_refund(args["customer_id"], float(args["amount"]), args["reason"], key)
    if key:
        store.save_idempotent("refund:" + key, "create_refund", {"refund_id": refund_id})
    return {"refund_id": refund_id, "amount": args["amount"], "customer_id": args["customer_id"]}


def build_servers(store: Store) -> list[McpServer]:
    return [_tickets(store), _customers(store), _email(store), _refunds(store)]


def tool_descriptions(servers: list[McpServer]) -> dict[str, str]:
    return {name: tool.description for server in servers for name, tool in server.tools.items()}
