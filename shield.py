#!/usr/bin/env python3
"""CLI Entrypoint for Secret Shield — Pre-Commit, Repository & History Leak Auditor."""

from __future__ import annotations

import argparse
import json
import stat
import sys
from pathlib import Path
from typing import Any, Dict

from core.baseline import BaselineManager
from core.reporters import format_cli, format_json, format_sarif
from core.scanner import SecretScanner

BASE_DIR = Path(__file__).resolve().parent


def load_config() -> Dict[str, Any]:
    cfg_path = BASE_DIR / "config.json"
    if cfg_path.is_file():
        return json.loads(cfg_path.read_text(encoding="utf-8"))
    return {}


def install_pre_commit_hook(repo_dir: Path) -> Path:
    git_hooks_dir = repo_dir / ".git" / "hooks"
    if not git_hooks_dir.is_dir():
        raise RuntimeError(f"Not a valid Git repository: {repo_dir}")

    hook_path = git_hooks_dir / "pre-commit"
    script_path = Path(__file__).resolve()
    hook_content = (
        "#!/usr/bin/env sh\n"
        f'python3 "{script_path}" --staged\n'
    )
    hook_path.write_text(hook_content, encoding="utf-8")
    current_mode = hook_path.stat().st_mode
    hook_path.chmod(current_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return hook_path


def main() -> None:
    cfg = load_config()
    parser = argparse.ArgumentParser(description="Secret Shield v2.0 — Zero-Dependency Secret Scanner & DevSecOps Guard")
    parser.add_argument("path", nargs="?", default=".", help="Target directory or Git repository (default: .)")
    parser.add_argument("--staged", action="store_true", help="Scan staged Git changes (for pre-commit hooks)")
    parser.add_argument("--history", type=int, metavar="N", help="Audit last N Git commits for leaked secrets")
    parser.add_argument("--install-hook", action="store_true", help="Install automatic Git pre-commit hook")
    parser.add_argument("--write-baseline", action="store_true", help="Save current findings as SHA-256 baseline allowlist")
    parser.add_argument("--format", choices=["cli", "json", "sarif"], default="cli", help="Output report format")
    args = parser.parse_args()

    target_dir = Path(args.path).resolve()
    baseline_name = str(cfg.get("baseline_file", "secret-shield.baseline.json"))
    baseline_mgr = BaselineManager(target_dir / baseline_name)
    suppressed = set() if args.write_baseline else baseline_mgr.load_fingerprints()
    scanner = SecretScanner(config=cfg, suppressed=suppressed)

    try:
        if args.install_hook:
            hook = install_pre_commit_hook(target_dir)
            print(f"[+] Installed Secret Shield pre-commit hook at: {hook}")
            return

        if args.staged:
            report = scanner.scan_staged_git(target_dir)
        elif args.history is not None:
            report = scanner.scan_git_history(target_dir, max_commits=args.history)
        else:
            report = scanner.scan_directory(target_dir)

        if args.write_baseline:
            saved = baseline_mgr.save_baseline(report.findings)
            print(f"[+] Baseline saved ({len(report.findings)} fingerprints) to: {saved}")
            return

        if args.format == "json":
            print(format_json(report))
        elif args.format == "sarif":
            print(format_sarif(report))
        else:
            print(format_cli(report))

        if not report.ok:
            sys.exit(1)
    except Exception as exc:
        print(f"[secret-shield error] {exc}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
