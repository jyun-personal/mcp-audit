"""Core finding types for mcp-audit."""

from __future__ import annotations

import enum
from dataclasses import asdict, dataclass


class Severity(enum.Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    server: str
    title: str
    detail: str
    remediation: str
    owasp: str  # OWASP Top 10 for Agentic Applications reference, e.g. "ASI02"

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data
