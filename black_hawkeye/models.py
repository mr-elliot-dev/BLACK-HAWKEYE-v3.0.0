"""Shared result models."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass(slots=True)
class Finding:
    """A single informational or security observation."""

    module: str
    title: str
    severity: str
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class ScanResult:
    """Complete scan result persisted and rendered by the application."""

    target: str
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def add(self, finding: Finding) -> None:
        """Append a finding."""
        self.findings.append(finding)

    def to_dict(self) -> dict[str, Any]:
        """Convert the result into JSON-serializable data."""
        return {"target": self.target, "started_at": self.started_at,
                "findings": [asdict(item) for item in self.findings], "errors": self.errors}
