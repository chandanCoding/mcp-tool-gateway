"""Auto-register MCP tools from an OpenAPI 3 spec."""
from __future__ import annotations
from typing import Any, Callable

from .mcp import MCPTool

_HTTP = {"get", "post", "put", "patch", "delete"}


def tools_from_openapi(spec: dict[str, Any],
                       executor: Callable[[str, str, dict], Any]) -> list[MCPTool]:
    """Convert each OpenAPI operation into an MCPTool.

    `executor(method, path, args)` is invoked when the tool runs — wire it to an
    HTTP client (or a mock) so the gateway can call downstream APIs as tools.
    """
    tools: list[MCPTool] = []
    for path, methods in spec.get("paths", {}).items():
        for method, op in methods.items():
            if method.lower() not in _HTTP:
                continue
            name = op.get("operationId") or f"{method}_{path.strip('/').replace('/', '_')}"
            props: dict[str, Any] = {}
            required: list[str] = []
            for p in op.get("parameters", []):
                props[p["name"]] = {"type": p.get("schema", {}).get("type", "string"),
                                    "description": p.get("description", "")}
                if p.get("required"):
                    required.append(p["name"])
            schema = {"type": "object", "properties": props, "required": required}
            scope = (op.get("x-required-scope")
                     or (op.get("security") and "api:call") or None)

            def make_handler(m: str, pth: str) -> Callable[..., Any]:
                def handler(**kwargs: Any) -> Any:
                    return executor(m.upper(), pth, kwargs)
                return handler

            tools.append(MCPTool(name, op.get("summary", op.get("description", "")),
                                 schema, make_handler(method, path), scope))
    return tools
