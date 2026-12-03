#!/usr/bin/env python3
"""Baseline allowlist manager using SHA-256 fingerprints (no plaintext secrets saved)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Set

from core.models import SecretFinding


class BaselineManager:
    """Loads and persists suppressed finding fingerprints."""

    def __init__(self, baseline_path: Path) -> None:
        self.baseline_path = baseline_path

    def load_fingerprints(self) -> Set[str]:
        if not self.baseline_path.is_file():
            return set()
        try:
            payload = json.loads(self.baseline_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return set()
        items = payload.get("suppressed", [])
        if not isinstance(items, list):
            return set()
        return {str(entry["fingerprint"]) for entry in items if isinstance(entry, dict) and "fingerprint" in entry}

    def save_baseline(self, findings: Iterable[SecretFinding]) -> Path:
        entries = [
            {
                "fingerprint": item.fingerprint,
                "rule_id": item.rule_id,
                "file": item.file,
                "line": item.line,
                "masked_match": item.masked_match,
            }
            for item in findings
        ]
        document = {
            "tool": "secret-shield",
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "count": len(entries),
            "suppressed": entries,
        }
        self.baseline_path.write_text(f"{json.dumps(document, indent=2)}\n", encoding="utf-8")
        return self.baseline_path
