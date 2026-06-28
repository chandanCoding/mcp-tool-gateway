"""A minimal MCP-style tool server (JSON-RPC: tools/list, tools/call)."""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Any, Callable

from .errors import ToolError


@dataclass
class MCPTool:
    name: str
    description: str
    input_schema: dict[str, Any]
    handler: Callable[..., Any]
    required_scope: str | None = None


class MCPServer:
    """Implements the two core MCP methods over a simple dict protocol."""

    def __init__(self) -> None:
        self._tools: dict[str, MCPTool] = {}

    def register(self, tool: MCPTool) -> None:
        self._tools[tool.name] = tool

    def get(self, name: str) -> MCPTool:
        if name not in self._tools:
            raise ToolError(f"unknown tool '{name}'")
        return self._tools[name]

    def handle(self, request: dict[str, Any]) -> dict[str, Any]:
        method = request.get("method")
        rid = request.get("id")
        try:
            if method == "tools/list":
                result = {"tools": [
                    {"name": t.name, "description": t.description, "inputSchema": t.input_schema}
                    for t in self._tools.values()
                ]}
            elif method == "tools/call":
                params = request.get("params", {})
                tool = self.get(params.get("name", ""))
                output = tool.handler(**params.get("arguments", {}))
                result = {"content": [{"type": "text", "text": str(output)}], "isError": False}
            else:
                raise ToolError(f"unsupported method '{method}'")
            return {"jsonrpc": "2.0", "id": rid, "result": result}
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": rid,
                    "error": {"code": -32000, "message": str(exc)}}
