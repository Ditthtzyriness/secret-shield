#!/usr/bin/env python3
"""Shannon entropy calculation, secret masking, and false-positive filters."""

from __future__ import annotations

import hashlib
import math
import re

PLACEHOLDER_HINTS = (
    "example",
    "sample",
    "dummy",
    "placeholder",
    "your_token",
    "your_api_key",
    "your_secret",
    "changeme",
    "replace_me",
    "xxxxxxxx",
)

HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]{32,128}$")
PURE_SEQUENTIAL_RE = re.compile(r"^(?:0123456789|1234567890|abcdef)+$", re.IGNORECASE)


def shannon_entropy(data: str) -> float:
    """Calculates Shannon entropy in bits per character."""
    if not data:
        return 0.0
    length = len(data)
    counts: dict[str, int] = {}
    for ch in data:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return round(entropy, 3)


def is_false_positive(value: str) -> bool:
    """Filters explicit placeholder tokens, pure hex hashes, and low-variance strings."""
    low = value.lower()
    if any(hint in low for hint in PLACEHOLDER_HINTS):
        return True
    if HEX_ONLY_RE.fullmatch(value) or PURE_SEQUENTIAL_RE.fullmatch(value):
        return True
    if len(set(value)) <= 3:
        return True
    return False


def mask_secret(value: str) -> str:
    """Redacts the middle portion of a sensitive token for safe display and logging."""
    if len(value) <= 8:
        return "*" * len(value)
    hidden_len = min(12, len(value) - 8)
    return f"{value[:4]}{'*' * hidden_len}{value[-4:]}"


def compute_fingerprint(rule_id: str, file_path: str, raw_secret: str) -> str:
    """Generates a deterministic SHA-256 fingerprint without storing plaintext secrets."""
    material = f"{rule_id}:{file_path}:{raw_secret}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()[:24]
