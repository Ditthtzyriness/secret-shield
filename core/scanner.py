#!/usr/bin/env python3
"""Filesystem, Git Staged Diff, and Git Commit History Secret Scanner."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Set

from core.entropy import compute_fingerprint, is_false_positive, mask_secret, shannon_entropy
from core.models import ScanReport, SecretFinding
from core.rules import RULES

ASSIGNMENT_RE = re.compile(
    r"""(?i)\b(?:api_?key|secret_?key|auth_?token|access_?token|password|passwd|private_?key|client_?secret|bot_?token)\b\s*[:=]\s*["']([A-Za-z0-9_./+=-]{20,})["']"""
)


class SecretScanner:
    """Audits files, staged git diffs, and commit histories for credential leaks."""

    def __init__(self, config: Dict[str, Any] | None = None, suppressed: Set[str] | None = None) -> None:
        cfg = config or {}
        self.entropy_threshold = float(cfg.get("entropy_threshold", 4.2))
        self.min_token_length = int(cfg.get("min_token_length", 20))
        self.max_file_bytes = int(cfg.get("max_file_bytes", 1_048_576))
        self.ignore_dirs: Set[str] = set(cfg.get("ignore_dirs", [".git", "node_modules", "__pycache__"]))
        self.ignore_files: Set[str] = set(cfg.get("ignore_files", ["secret-shield.baseline.json"]))
        self.ignore_exts: Set[str] = {ext.lower() for ext in cfg.get("ignore_extensions", [])}
        self.suppressed: Set[str] = suppressed or set()

    def scan_line(
        self,
        line: str,
        file_path: str,
        line_no: int,
        commit_hash: str | None = None,
    ) -> tuple[List[SecretFinding], int]:
        """Scans a single line and returns (active_findings, suppressed_count)."""
        if "secret-shield:ignore" in line:
            return [], 0

        active: List[SecretFinding] = []
        suppressed_count = 0
        matched_spans: Set[tuple[int, int]] = set()

        for rule in RULES:
            for match in rule.pattern.finditer(line):
                secret = match.group(0)
                if is_false_positive(secret):
                    continue
                matched_spans.add((match.start(), match.end()))
                fp = compute_fingerprint(rule.rule_id, file_path, secret)
                if fp in self.suppressed:
                    suppressed_count += 1
                    continue
                active.append(
                    SecretFinding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        file=file_path,
                        line=line_no,
                        masked_match=mask_secret(secret),
                        fingerprint=fp,
                        entropy=shannon_entropy(secret),
                        commit_hash=commit_hash,
                    )
                )

        for assign in ASSIGNMENT_RE.finditer(line):
            candidate = assign.group(1)
            span = (assign.start(1), assign.end(1))
            if any(s[0] <= span[0] and span[1] <= s[1] for s in matched_spans):
                continue
            if len(candidate) < self.min_token_length or is_false_positive(candidate):
                continue
            entropy = shannon_entropy(candidate)
            if entropy >= self.entropy_threshold:
                fp = compute_fingerprint("SEC-ENT", file_path, candidate)
                if fp in self.suppressed:
                    suppressed_count += 1
                    continue
                active.append(
                    SecretFinding(
                        rule_id="SEC-ENT",
                        title="High-Entropy Hardcoded Credential Assignment",
                        severity="HIGH",
                        file=file_path,
                        line=line_no,
                        masked_match=mask_secret(candidate),
                        fingerprint=fp,
                        entropy=entropy,
                        commit_hash=commit_hash,
                    )
                )

        return active, suppressed_count

    def scan_directory(self, root_dir: Path) -> ScanReport:
        """Recursively audits regular UTF-8 files inside root_dir."""
        findings: List[SecretFinding] = []
        suppressed_total = 0
        scanned_files = 0

        for path in sorted(root_dir.rglob("*")):
            if any(part in self.ignore_dirs for part in path.parts):
                continue
            if not path.is_file() or path.name in self.ignore_files or path.suffix.lower() in self.ignore_exts:
                continue
            try:
                if path.stat().st_size > self.max_file_bytes:
                    continue
                content = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue

            scanned_files += 1
            rel_path = path.relative_to(root_dir).as_posix()
            for idx, line in enumerate(content.splitlines(), start=1):
                line_findings, line_suppressed = self.scan_line(line, rel_path, idx)
                findings.extend(line_findings)
                suppressed_total += line_suppressed

        return self._build_report(findings, scanned_files, suppressed_total, mode="directory")

    def scan_staged_git(self, repo_dir: Path) -> ScanReport:
        """Scans only staged additions (git diff --cached) for pre-commit protection."""
        proc = subprocess.run(
            ["git", "diff", "--cached", "--unified=0", "--no-color"],
            cwd=str(repo_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git diff --cached failed: {proc.stderr.strip()}")

        findings, suppressed_total, touched = self._parse_unified_diff(proc.stdout, commit_hash=None)
        return self._build_report(findings, len(touched), suppressed_total, mode="git-staged")

    def scan_git_history(self, repo_dir: Path, max_commits: int = 50) -> ScanReport:
        """Audits historical git commits for leaked secrets left in past revisions."""
        proc = subprocess.run(
            [
                "git",
                "log",
                f"-n{max(1, max_commits)}",
                "-p",
                "--unified=0",
                "--no-color",
                "--pretty=format:COMMIT_HASH:%h",
            ],
            cwd=str(repo_dir),
            capture_output=True,
            text=True,
            errors="replace",
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git log failed: {proc.stderr.strip()}")

        findings: List[SecretFinding] = []
        suppressed_total = 0
        touched_files: Set[str] = set()
        current_commit: str | None = None
        buffer: List[str] = []

        for line in proc.stdout.splitlines():
            if line.startswith("COMMIT_HASH:"):
                if buffer:
                    f_chunk, s_chunk, t_chunk = self._parse_unified_diff("\n".join(buffer), current_commit)
                    findings.extend(f_chunk)
                    suppressed_total += s_chunk
                    touched_files.update(t_chunk)
                    buffer.clear()
                current_commit = line.split(":", 1)[1].strip()
            else:
                buffer.append(line)

        if buffer:
            f_chunk, s_chunk, t_chunk = self._parse_unified_diff("\n".join(buffer), current_commit)
            findings.extend(f_chunk)
            suppressed_total += s_chunk
            touched_files.update(t_chunk)

        return self._build_report(findings, len(touched_files), suppressed_total, mode=f"git-history(last={max_commits})")

    def _parse_unified_diff(
        self,
        diff_text: str,
        commit_hash: str | None,
    ) -> tuple[List[SecretFinding], int, Set[str]]:
        findings: List[SecretFinding] = []
        suppressed_total = 0
        touched_files: Set[str] = set()
        current_file = "unknown"
        current_line = 0

        for raw_line in diff_text.splitlines():
            if raw_line.startswith("+++ b/"):
                current_file = raw_line[6:].strip()
                if current_file not in self.ignore_files:
                    touched_files.add(current_file)
            elif raw_line.startswith("@@ "):
                match = re.search(r"\+(\d+)", raw_line)
                if match:
                    current_line = int(match.group(1))
            elif raw_line.startswith("+") and not raw_line.startswith("+++"):
                if current_file in self.ignore_files:
                    continue
                added_text = raw_line[1:]
                line_findings, line_suppressed = self.scan_line(
                    added_text,
                    current_file,
                    current_line,
                    commit_hash=commit_hash,
                )
                findings.extend(line_findings)
                suppressed_total += line_suppressed
                current_line += 1

        return findings, suppressed_total, touched_files

    @staticmethod
    def _build_report(
        findings: List[SecretFinding],
        files_checked: int,
        suppressed_count: int,
        mode: str,
    ) -> ScanReport:
        breakdown = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0}
        for item in findings:
            if item.severity in breakdown:
                breakdown[item.severity] += 1

        return ScanReport(
            ok=len(findings) == 0,
            mode=mode,
            files_scanned=files_checked,
            total_findings=len(findings),
            suppressed_count=suppressed_count,
            severity_breakdown=breakdown,
            findings=findings,
        )
