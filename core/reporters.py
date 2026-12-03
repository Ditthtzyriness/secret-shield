#!/usr/bin/env python3
"""Output formatters for Terminal CLI, JSON, and GitHub Code Scanning SARIF v2.1.0."""

from __future__ import annotations

import json
from typing import Any, Dict

from core.models import ScanReport
from core.rules import RULES

SARIF_LEVEL_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
}


def format_cli(report: ScanReport) -> str:
    lines = [
        "",
        "=====================================================================",
        "  SECRET SHIELD v2.0 — DEVSECOPS CREDENTIAL & ENTROPY AUDITOR",
        "=====================================================================",
        f"  Scan Mode        : {report.mode}",
        f"  Files Checked    : {report.files_scanned}",
        f"  Active Findings  : {report.total_findings}",
        f"  Suppressed (Base): {report.suppressed_count}",
        (
            f"  Severity         : CRITICAL={report.severity_breakdown['CRITICAL']} | "
            f"HIGH={report.severity_breakdown['HIGH']} | MEDIUM={report.severity_breakdown['MEDIUM']}"
        ),
        "---------------------------------------------------------------------",
    ]
    if not report.findings:
        lines.append("  [PASS] No leaked secrets or high-entropy credentials detected.")
    else:
        for item in report.findings:
            commit_tag = f" @ commit {item.commit_hash}" if item.commit_hash else ""
            lines.append(f"  [{item.severity}] {item.rule_id} — {item.title}{commit_tag}")
            lines.append(f"     Location    : {item.file}:{item.line}")
            lines.append(f"     Match       : {item.masked_match} (entropy={item.entropy})")
            lines.append(f"     Fingerprint : {item.fingerprint}")
    lines.append("=====================================================================\n")
    return "\n".join(lines)


def format_json(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2)


def format_sarif(report: ScanReport) -> str:
    """Builds a SARIF v2.1.0 document compatible with GitHub Security Code Scanning."""
    rule_descriptors = [
        {
            "id": rule.rule_id,
            "name": rule.title.replace(" ", ""),
            "shortDescription": {"text": rule.title},
            "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(rule.severity, "warning")},
        }
        for rule in RULES
    ]
    rule_descriptors.append(
        {
            "id": "SEC-ENT",
            "name": "HighEntropyCredentialAssignment",
            "shortDescription": {"text": "High-Entropy Hardcoded Credential Assignment"},
            "defaultConfiguration": {"level": "error"},
        }
    )

    results = []
    for item in report.findings:
        results.append(
            {
                "ruleId": item.rule_id,
                "level": SARIF_LEVEL_MAP.get(item.severity, "warning"),
                "message": {
                    "text": f"{item.title} detected (masked={item.masked_match}, entropy={item.entropy})."
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": item.file},
                            "region": {"startLine": max(1, item.line)},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": item.fingerprint},
            }
        )

    sarif_doc: Dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "secret-shield",
                        "version": "2.0.0",
                        "informationUri": "https://github.com/Ditthtzyriness/secret-shield",
                        "rules": rule_descriptors,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)
