#!/usr/bin/env python3
"""Curated high-precision credential detection rules."""

from __future__ import annotations

import re
from typing import List

from core.models import SecretRule

RULES: List[SecretRule] = [
    SecretRule(
        rule_id="SEC-001",
        title="Bot API Token (Numeric ID + 35-char Secret)",
        severity="CRITICAL",
        pattern=re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"),
    ),
    SecretRule(
        rule_id="SEC-002",
        title="GitHub Personal Access / Fine-Grained Token",
        severity="CRITICAL",
        pattern=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|github_pat_[A-Za-z0-9_]{22,}"),
    ),
    SecretRule(
        rule_id="SEC-003",
        title="LLM Provider API Key (OpenAI / Anthropic)",
        severity="CRITICAL",
        pattern=re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b"),
    ),
    SecretRule(
        rule_id="SEC-004",
        title="Google Cloud / Firebase API Key",
        severity="HIGH",
        pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ),
    SecretRule(
        rule_id="SEC-005",
        title="AWS Access Key ID",
        severity="CRITICAL",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    SecretRule(
        rule_id="SEC-006",
        title="Cryptographic Private Key Header (RSA/EC/OPENSSH/PGP)",
        severity="CRITICAL",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    SecretRule(
        rule_id="SEC-007",
        title="Database Connection URI with Embedded Credentials",
        severity="HIGH",
        pattern=re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s]+:[^@\s]+@[^\s\"']+"),
    ),
    SecretRule(
        rule_id="SEC-008",
        title="Hardcoded JSON Web Token (JWT)",
        severity="MEDIUM",
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    SecretRule(
        rule_id="SEC-009",
        title="Payment Gateway / Webhook Secret Key (Midtrans/Stripe/DOKU)",
        severity="HIGH",
        pattern=re.compile(r"\b(?:SB-Mid-server-|Mid-server-|sk_live_|rk_live_|whsec_)[A-Za-z0-9_-]{16,}\b"),
    ),
    SecretRule(
        rule_id="SEC-010",
        title="Incoming ChatOps Webhook URL",
        severity="HIGH",
        pattern=re.compile(
            r"https://(?:hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+|discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+)"
        ),
    ),
]
