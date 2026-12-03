#!/usr/bin/env python3
"""Comprehensive unit and integration tests for Secret Shield v2.0."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from core.baseline import BaselineManager
from core.entropy import is_false_positive, mask_secret, shannon_entropy
from core.models import ScanReport
from core.reporters import format_sarif
from core.scanner import SecretScanner


class TestSecretShield(unittest.TestCase):
    def setUp(self) -> None:
        self.scanner = SecretScanner()

    def test_detects_bot_and_github_tokens(self) -> None:
        bot_line = 'BOT_TOKEN = "7482910456:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawX"'
        gh_line = 'GH_PAT = "ghp_9KpL2mN8qR4vW7xZ1bC5dF3gH6jK0lM4nP8q"'
        bot_res, _ = self.scanner.scan_line(bot_line, "bot.py", 12)
        gh_res, _ = self.scanner.scan_line(gh_line, "deploy.sh", 3)
        self.assertEqual(len(bot_res), 1)
        self.assertEqual(len(gh_res), 1)
        self.assertEqual(bot_res[0].rule_id, "SEC-001")
        self.assertEqual(gh_res[0].rule_id, "SEC-002")

    def test_detects_payment_and_database_secrets(self) -> None:
        mid_line = 'SERVER_KEY = "SB-Mid-server-AbCdEfGhIjKlMnOpQrStUvWx"'
        db_line = 'DB_URL = "postgresql://root:SuperSecret99@10.0.0.5:5432/app"'
        mid_res, _ = self.scanner.scan_line(mid_line, "pay.js", 5)
        db_res, _ = self.scanner.scan_line(db_line, "db.py", 8)
        self.assertEqual(mid_res[0].rule_id, "SEC-009")
        self.assertEqual(db_res[0].rule_id, "SEC-007")

    def test_ignores_placeholders_hex_hashes_and_inline_pragma(self) -> None:
        self.assertTrue(is_false_positive("your_api_key_placeholder_12345"))
        self.assertTrue(is_false_positive("a" * 40))
        ignored, _ = self.scanner.scan_line(
            'token = "7482910456:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawX" # secret-shield:ignore',
            "test_fixture.py",
            1,
        )
        self.assertEqual(ignored, [])

    def test_entropy_and_masking_helpers(self) -> None:
        self.assertGreater(shannon_entropy("x9K#mP2$vL8@qR5!wZ7&nB4*"), 4.2)
        masked = mask_secret("ghp_9KpL2mN8qR4vW7xZ1bC5dF3gH6j")
        self.assertTrue(masked.startswith("ghp_"))
        self.assertTrue(masked.endswith("3gH6j"[-4:]))

    def test_baseline_suppression_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret_val = "ghp_9KpL2mN8qR4vW7xZ1bC5dF3gH6jK0lM4nP8q"
            (root / "app.py").write_text(f'TOKEN = "{secret_val}"\n', encoding="utf-8")

            initial = self.scanner.scan_directory(root)
            self.assertFalse(initial.ok)
            self.assertEqual(initial.total_findings, 1)

            bm = BaselineManager(root / "secret-shield.baseline.json")
            bm.save_baseline(initial.findings)

            scanner_with_base = SecretScanner(suppressed=bm.load_fingerprints())
            after = scanner_with_base.scan_directory(root)
            self.assertTrue(after.ok)
            self.assertEqual(after.suppressed_count, 1)

    def test_sarif_output_is_valid_schema_210(self) -> None:
        placeholder_findings, _ = self.scanner.scan_line('KEY = "AKIAIOSFODNN7EXAMPLE"', "aws.py", 7)
        self.assertEqual(len(placeholder_findings), 0)

        real_findings, _ = self.scanner.scan_line('KEY = "AKIA9876543210ZYXWVU"', "aws.py", 7)
        self.assertEqual(len(real_findings), 1)

        report = ScanReport(
            ok=False,
            mode="directory",
            files_scanned=1,
            total_findings=len(real_findings),
            suppressed_count=0,
            severity_breakdown={"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0},
            findings=real_findings,
        )
        sarif = json.loads(format_sarif(report))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "SEC-005")

    def test_git_staged_and_history_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init"], cwd=str(repo), capture_output=True, check=True)
            subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.name", "Dev"], cwd=str(repo), check=True)

            leaked_file = repo / "config.py"
            leaked_file.write_text('TOK = "7482910456:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawX"\n', encoding="utf-8")
            subprocess.run(["git", "add", "config.py"], cwd=str(repo), check=True)

            staged_report = self.scanner.scan_staged_git(repo)
            self.assertFalse(staged_report.ok)
            self.assertEqual(staged_report.total_findings, 1)

            subprocess.run(["git", "commit", "-m", "initial"], cwd=str(repo), capture_output=True, check=True)
            history_report = self.scanner.scan_git_history(repo, max_commits=5)
            self.assertFalse(history_report.ok)
            self.assertEqual(history_report.total_findings, 1)
            self.assertIsNotNone(history_report.findings[0].commit_hash)


if __name__ == "__main__":
    unittest.main()
