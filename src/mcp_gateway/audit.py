"""Structured, append-only audit log."""
from __future__ import annotations
import time
from dataclasses import dataclass, field


@dataclass
class AuditEntry:
    ts: float
    principal: str
    action: str
    tool: str | None
    outcome: str
    detail: str = ""


@dataclass
class AuditLog:
    entries: list[AuditEntry] = field(default_factory=list)

    def record(self, principal: str, action: str, outcome: str,
               tool: str | None = None, detail: str = "") -> None:
        self.entries.append(AuditEntry(time.time(), principal, action, tool, outcome, detail))

    def for_principal(self, principal: str) -> list[AuditEntry]:
        return [e for e in self.entries if e.principal == principal]
