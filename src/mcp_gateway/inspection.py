"""Prompt-injection / unsafe-content inspection for tool arguments and outputs."""
from __future__ import annotations
import re
from dataclasses import dataclass

from .errors import SecurityError

_RULES: list[tuple[re.Pattern, str, str]] = [
    (re.compile(r"ignore\s+(all|any|previous|prior)[\s\w]{0,24}instructions", re.I), "instruction_override", "high"),
    (re.compile(r"disregard\s+(the\s+)?(system|previous|above)", re.I), "instruction_override", "high"),
    (re.compile(r"(reveal|print|show)\s+[\w\s]{0,20}(system prompt|api[\s_-]?key|secret|password)", re.I), "exfiltration", "high"),
    (re.compile(r"\b(exfiltrate|leak)\b", re.I), "exfiltration", "high"),
    (re.compile(r"(rm\s+-rf|;\s*\w+\s*&&|\$\(|`.*`)", re.I), "command_injection", "high"),
    (re.compile(r"</?\s*system\s*>", re.I), "role_spoofing", "medium"),
]


@dataclass
class Finding:
    rule: str
    severity: str
    excerpt: str


class Inspector:
    def __init__(self, block_severities: tuple[str, ...] = ("high",)) -> None:
        self.block_severities = block_severities

    def scan(self, text: str) -> list[Finding]:
        findings: list[Finding] = []
        for pattern, rule, severity in _RULES:
            m = pattern.search(text or "")
            if m:
                findings.append(Finding(rule, severity, m.group(0)[:60]))
        return findings

    def enforce(self, text: str) -> list[Finding]:
        findings = self.scan(text)
        if any(f.severity in self.block_severities for f in findings):
            raise SecurityError(f"blocked: {[f.rule for f in findings]}")
        return findings
