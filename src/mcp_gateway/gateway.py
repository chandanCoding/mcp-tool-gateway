"""Secure tool-execution plane: auth → rate limit → injection inspection → execute → audit."""
from __future__ import annotations
import json
from dataclasses import dataclass, field
from typing import Any

from .audit import AuditLog
from .errors import AuthError, GatewayError, SecurityError
from .inspection import Inspector
from .jwt_auth import Principal, verify
from .mcp import MCPServer
from .rate_limit import RateLimiter


@dataclass
class SecureToolGateway:
    """Front door for agent tool calls, enforcing identity, quota, and safety."""
    server: MCPServer
    secret: str
    rate_limiter: RateLimiter = field(default_factory=RateLimiter)
    inspector: Inspector = field(default_factory=Inspector)
    audit: AuditLog = field(default_factory=AuditLog)

    def handle(self, request: dict[str, Any], token: str) -> dict[str, Any]:
        # 1) Authenticate
        try:
            principal = verify(token, self.secret)
        except AuthError as exc:
            self.audit.record("anonymous", request.get("method", "?"), "auth_denied", detail=str(exc))
            return self._err(request, exc)

        # 2) Rate limit
        try:
            self.rate_limiter.check(principal.subject)
        except GatewayError as exc:
            self.audit.record(principal.subject, request.get("method", "?"), "rate_limited", detail=str(exc))
            return self._err(request, exc)

        method = request.get("method")
        # 3) Authorize + inspect tool calls
        if method == "tools/call":
            params = request.get("params", {})
            name = params.get("name", "")
            try:
                tool = self.server.get(name)
                if tool.required_scope and not principal.has(tool.required_scope):
                    raise AuthError(f"missing scope '{tool.required_scope}'")
                self.inspector.enforce(json.dumps(params.get("arguments", {})))
            except GatewayError as exc:
                self.audit.record(principal.subject, "tools/call",
                                  exc.code, tool=name, detail=str(exc))
                return self._err(request, exc)

        # 4) Execute
        response = self.server.handle(request)

        # 5) Inspect output + audit
        if method == "tools/call" and "result" in response:
            text = "".join(c.get("text", "") for c in response["result"].get("content", []))
            findings = self.inspector.scan(text)
            outcome = "ok" if not findings else f"flagged:{[f.rule for f in findings]}"
            self.audit.record(principal.subject, "tools/call", outcome,
                              tool=request.get("params", {}).get("name"))
        else:
            self.audit.record(principal.subject, method or "?", "ok")
        return response

    @staticmethod
    def _err(request: dict[str, Any], exc: GatewayError) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": request.get("id"),
                "error": {"code": exc.code, "message": str(exc)}}
