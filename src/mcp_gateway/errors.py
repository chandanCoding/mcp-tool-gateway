"""Gateway error hierarchy."""
from __future__ import annotations


class GatewayError(Exception):
    code = "gateway_error"


class AuthError(GatewayError):
    code = "unauthorized"


class RateLimitError(GatewayError):
    code = "rate_limited"


class SecurityError(GatewayError):
    code = "security_blocked"


class ToolError(GatewayError):
    code = "tool_error"
