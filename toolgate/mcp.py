"""Minimal MCP (Model Context Protocol) JSON-RPC surface.

The official Python SDK is not a runtime dependency here: this module speaks
the same JSON-RPC 2.0 messages (``initialize``, ``ping``, ``tools/list``,
``tools/call``) so the gateway can present itself as an MCP server and forward
to upstream servers without pulling the SDK into the offline test path.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Callable

from .schema import SchemaError, validate

PROTOCOL_VERSION = "2025-06-18"


@dataclass
class ToolSpec:
    name: str
    description: str
    input_schema: dict
    handler: Callable[[dict], object]
    server: str = ""

    def descriptor(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
        }


class ToolError(Exception):
    """A tool failed while executing (returned as an MCP isError result)."""


@dataclass
class McpServer:
    name: str
    version: str = "0.1.0"
    tools: dict[str, ToolSpec] = field(default_factory=dict)

    def add(self, tool: ToolSpec) -> None:
        tool.server = self.name
        self.tools[tool.name] = tool

    # -- JSON-RPC dispatch -------------------------------------------------
    def handle(self, request: dict) -> dict | None:
        if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
            return _error(None, -32600, "invalid request")
        method = request.get("method")
        request_id = request.get("id")
        params = request.get("params") or {}
        if method is None:
            return _error(request_id, -32600, "missing method")
        if method.startswith("notifications/"):
            return None
        if method == "initialize":
            return _result(
                request_id,
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": self.name, "version": self.version},
                },
            )
        if method == "ping":
            return _result(request_id, {})
        if method == "tools/list":
            return _result(request_id, {"tools": [tool.descriptor() for tool in self.tools.values()]})
        if method == "tools/call":
            return self._call(request_id, params)
        return _error(request_id, -32601, f"method not found: {method}")

    def _call(self, request_id: object, params: dict) -> dict:
        name = params.get("name")
        arguments = params.get("arguments") or {}
        tool = self.tools.get(name)
        if tool is None:
            return _error(request_id, -32602, f"unknown tool: {name}")
        try:
            validate(arguments, tool.input_schema)
        except SchemaError as exc:
            return _error(request_id, -32602, f"invalid arguments: {exc}")
        try:
            output = tool.handler(arguments)
        except ToolError as exc:
            return _result(request_id, {"content": [{"type": "text", "text": str(exc)}], "isError": True})
        except Exception as exc:  # noqa: BLE001 - tool failures become MCP isError
            return _result(request_id, {"content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}], "isError": True})
        if isinstance(output, str):
            text = output
        else:
            text = json.dumps(output, sort_keys=True)
        return _result(request_id, {"content": [{"type": "text", "text": text}], "isError": False})


def _result(request_id: object, result: object) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _error(request_id: object, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


class DirectClient:
    """Calls mock servers with no gateway in between (the "gateway off" arm)."""

    def __init__(self, servers: list[McpServer]) -> None:
        self.servers = servers
        self._index: dict[str, ToolSpec] = {}
        for server in servers:
            for name, tool in server.tools.items():
                self._index[name] = tool

    def list_tools(self) -> list[dict]:
        return [tool.descriptor() for tool in self._index.values()]

    def call(self, name: str, arguments: dict) -> dict:
        tool = self._index.get(name)
        if tool is None:
            return {"isError": True, "text": f"unknown tool: {name}"}
        try:
            validate(arguments, tool.input_schema)
        except SchemaError as exc:
            return {"isError": True, "text": f"invalid arguments: {exc}"}
        try:
            output = tool.handler(arguments)
        except Exception as exc:  # noqa: BLE001
            return {"isError": True, "text": f"{type(exc).__name__}: {exc}"}
        return {"isError": False, "text": output if isinstance(output, str) else json.dumps(output, sort_keys=True)}
