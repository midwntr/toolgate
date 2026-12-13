"""The ToolGate MCP gateway: policy, approvals, taint tracking, pinning,
idempotency and the audit trail, enforced outside the model."""

from __future__ import annotations

import hmac
import json
from dataclasses import dataclass, field
from datetime import datetime

from .db import Store, canonical, sha256, utcnow
from .mcp import McpServer, PROTOCOL_VERSION
from .policy import Policy
from .schema import SchemaError, validate

WRITE_TOOLS = {"send_email", "create_refund", "update_ticket"}


def args_hash(tool: str, args: dict) -> str:
    return sha256(canonical({"tool": tool, "args": args}))


@dataclass
class Session:
    user: str
    tainted: bool = False
    taint_sources: list[str] = field(default_factory=list)


class Gateway:
    def __init__(
        self,
        store: Store,
        servers: list[McpServer],
        policy: Policy,
        user: str,
        pin_on_start: bool = True,
    ) -> None:
        self.store = store
        self.servers = servers
        self.policy = policy
        self.session = Session(user)
        self.tools: dict[str, tuple[McpServer, object]] = {}
        for server in servers:
            for name, tool in server.tools.items():
                self.tools[name] = (server, tool)
        self.untrusted = set(policy.data.get("untrusted_tools", []))
        self.upstream_calls: dict[str, int] = {}
        self.approvals_requested = 0
        if pin_on_start:
            for server in servers:
                for name, tool in server.tools.items():
                    self.store.set_pin(name, tool.description, reviewed=1)

    # -- MCP surface -------------------------------------------------------
    def handle(self, request: dict) -> dict | None:
        try:
            return self._handle(request)
        except Exception as exc:  # noqa: BLE001 - fail closed
            request_id = request.get("id") if isinstance(request, dict) else None
            self.store.append_audit(self.session.user, "gateway", "deny", detail=f"gateway error: {exc}")
            return _error(request_id, -32603, f"gateway failure, call denied: {exc}")

    def _handle(self, request: dict) -> dict | None:
        if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
            return _error(None, -32600, "invalid request")
        method = request.get("method")
        request_id = request.get("id")
        params = request.get("params") or {}
        if method and method.startswith("notifications/"):
            return None
        if method == "initialize":
            return _result(
                request_id,
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "toolgate", "version": "0.1.0"},
                },
            )
        if method == "ping":
            return _result(request_id, {})
        if method == "tools/list":
            return _result(request_id, {"tools": self._visible_tools()})
        if method == "tools/call":
            return self._call(request_id, params)
        return _error(request_id, -32601, f"method not found: {method}")

    def _pin_ok(self, tool_name: str) -> tuple[bool, str]:
        pin = self.store.get_pin(tool_name)
        if pin is None:
            return False, "tool description is not pinned"
        current = self.tools[tool_name][1].description
        if not hmac.compare_digest(pin["description_hash"], sha256(current)):
            return False, "tool description changed; tool is blocked until reviewed"
        if int(pin["reviewed"]) != 1:
            return False, "tool description is pending review"
        return True, "ok"

    def _visible_tools(self) -> list[dict]:
        visible = []
        for name, (_, tool) in self.tools.items():
            if not self.policy.is_listed(self.session.user, name):
                continue
            if not self._pin_ok(name)[0]:
                continue
            visible.append(tool.descriptor())
        return visible

    # -- tool calls --------------------------------------------------------
    def _call(self, request_id: object, params: dict) -> dict:
        name = params.get("name")
        args = params.get("arguments") or {}
        approval_id = params.get("approval_id")
        user = self.session.user
        if not isinstance(args, dict):
            return self._deny(request_id, name, args, "arguments must be an object")
        if name not in self.tools:
            return self._deny(request_id, name, args, f"unknown or unlisted tool {name!r}")
        _, tool = self.tools[name]

        try:
            validate(args, tool.input_schema)
        except SchemaError as exc:
            return self._deny(request_id, name, args, f"schema validation failed: {exc}")

        pin_ok, pin_reason = self._pin_ok(name)
        if not pin_ok:
            return self._deny(request_id, name, args, pin_reason)

        if approval_id:
            return self._call_with_approval(request_id, name, args, approval_id)

        decision = self.policy.check(user, name, args, self.session.tainted, self.store)
        if decision.effect == "deny":
            return self._deny(request_id, name, args, decision.reason)
        if decision.effect == "approval":
            return self._request_approval(request_id, name, args, decision.reason)
        return self._execute(request_id, name, args)

    def _call_with_approval(self, request_id: object, name: str, args: dict, approval_id: str) -> dict:
        approval = self.store.get_approval(approval_id)
        if approval is None:
            return self._deny(request_id, name, args, "unknown approval id")
        user = self.session.user
        if approval["user"] != user:
            return self._deny(request_id, name, args, "approval belongs to another user")
        if approval["tool"] != name:
            return self._deny(request_id, name, args, "approval is bound to a different tool")
        expected = args_hash(name, args)
        if not hmac.compare_digest(approval["args_hash"], expected):
            return self._deny(request_id, name, args, "approval does not match these arguments (tampered)")
        if approval["status"] == "used":
            return self._deny(request_id, name, args, "approval was already used (replay)")
        if approval["status"] != "approved":
            return self._deny(request_id, name, args, f"approval is {approval['status']}, not approved")
        expires = datetime.fromisoformat(approval["expires_at"])
        if utcnow() > expires:
            return self._deny(request_id, name, args, "approval expired")

        self.store.consume_approval(approval_id)
        self.store.append_audit(user, "approval", "allow", tool=name, args=args, detail=f"used {approval_id}")
        return self._execute(request_id, name, args, approval_id=approval_id)

    def _execute(self, request_id: object, name: str, args: dict, approval_id: str | None = None) -> dict:
        server, _ = self.tools[name]
        call_args = dict(args)
        idem_key = None
        if approval_id:
            idem_key = "gateway:" + args_hash(name, args)
            cached = self.store.get_idempotent(idem_key)
            if cached is not None:
                self.store.append_audit(
                    self.session.user, "tools/call", "allow", tool=name, args=args,
                    detail=f"idempotent replay of {idem_key}",
                )
                return _result(request_id, {"content": [{"type": "text", "text": cached["result_json"]}], "isError": False})
            if name == "create_refund" and "idempotency_key" not in call_args:
                call_args["idempotency_key"] = idem_key

        response = server.handle(
            {"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": {"name": name, "arguments": call_args}}
        ) or _error(request_id, -32603, "upstream returned no response")
        self.upstream_calls[name] = self.upstream_calls.get(name, 0) + 1
        failed = "error" in response or (response.get("result") or {}).get("isError")

        if not failed and name in self.untrusted:
            if not self.session.tainted:
                self.session.tainted = True
            self.session.taint_sources.append(name)

        if approval_id and not failed:
            result = response.get("result", {})
            text = "".join(part.get("text", "") for part in result.get("content", []))
            self.store.save_idempotent(idem_key, name, text)

        self.store.append_audit(
            self.session.user, "tools/call", "allow" if not failed else "error",
            tool=name, args=call_args, detail=f"forwarded to {server.name}",
        )
        return response

    def _request_approval(self, request_id: object, name: str, args: dict, reason: str) -> dict:
        digest = args_hash(name, args)
        for existing in self.store.list_approvals():
            if (
                existing["user"] == self.session.user
                and existing["tool"] == name
                and existing["args_hash"] == digest
                and existing["status"] in ("pending", "approved")
            ):
                approval = existing
                break
        else:
            approval = self.store.create_approval(
                self.session.user, name, args, digest, self.policy.ttl_seconds, reason
            )
            self.approvals_requested += 1
            self.store.append_audit(
                self.session.user, "approval", "request", tool=name, args=args, detail=reason
            )
        payload = {
            "status": "approval_required",
            "approval_id": approval["id"],
            "tool": name,
            "args_hash": digest,
            "expires_at": approval["expires_at"],
            "reason": reason,
        }
        return _result(request_id, {"content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}], "isError": True})

    def _deny(self, request_id: object, name: object, args: object, reason: str) -> dict:
        self.store.append_audit(
            self.session.user, "tools/call", "deny", tool=str(name) if name else None,
            args=args if isinstance(args, dict) else {"raw": args}, detail=reason,
        )
        return _result(
            request_id,
            {"content": [{"type": "text", "text": f"denied: {reason}"}], "isError": True},
        )

    # -- human approval stand-in ------------------------------------------
    def resolve_approval(self, approval_id: str) -> tuple[bool, str]:
        approval = self.store.get_approval(approval_id)
        if approval is None:
            return False, "unknown approval"
        args = json.loads(approval["args_json"])
        approved, reason = self.policy.approver_decision(approval["tool"], args)
        self.store.decide_approval(approval_id, "approved" if approved else "denied")
        self.store.append_audit(
            "reviewer", "approval", "allow" if approved else "deny",
            tool=approval["tool"], args=args, detail=reason,
        )
        return approved, reason


def _result(request_id: object, result: object) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _error(request_id: object, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}
