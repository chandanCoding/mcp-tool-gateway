"""mcp-tool-gateway — a secure MCP tool-execution plane for agentic systems."""
from .audit import AuditEntry, AuditLog
from .errors import AuthError, GatewayError, RateLimitError, SecurityError, ToolError
from .gateway import SecureToolGateway
from .inspection import Finding, Inspector
from .jwt_auth import Principal, encode, verify
from .mcp import MCPServer, MCPTool
from .openapi import tools_from_openapi
from .rate_limit import RateLimiter, TokenBucket

__all__ = [
    "SecureToolGateway", "MCPServer", "MCPTool", "tools_from_openapi",
    "Inspector", "Finding", "RateLimiter", "TokenBucket",
    "Principal", "encode", "verify", "AuditLog", "AuditEntry",
    "GatewayError", "AuthError", "RateLimitError", "SecurityError", "ToolError",
]
__version__ = "0.1.0"
