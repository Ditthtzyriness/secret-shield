#!/usr/bin/env python3
"""Immutable domain models and value objects for Secret Shield."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Pattern


@dataclass(frozen=True)
class SecretRule:
    """Represents a deterministic regex rule for credential detection."""

    rule_id: str
    title: str
    severity: str
    pattern: Pattern[str]


@dataclass(frozen=True)
class SecretFinding:
    """Represents a single verified credential or high-entropy leak finding."""

    rule_id: str
    title: str
    severity: str
    file: str
    line: int
    masked_match: str
    fingerprint: str
    entropy: float
    commit_hash: str | None = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ScanReport:
    """Aggregated audit report across directory, staged diff, or git history."""

    ok: bool
    mode: str
    files_scanned: int
    total_findings: int
    suppressed_count: int
    severity_breakdown: Dict[str, int]
    findings: List[SecretFinding]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "mode": self.mode,
            "files_scanned": self.files_scanned,
            "total_findings": self.total_findings,
            "suppressed_count": self.suppressed_count,
            "severity_breakdown": self.severity_breakdown,
            "findings": [item.to_dict() for item in self.findings],
        }
