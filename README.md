# Secret Shield (`secret-shield`)

Zero-dependency **DevSecOps Secret Scanner, Git History Auditor, Baseline Allowlist Engine & SARIF v2.1.0 Security CLI** engineered in **Python 3**. Built to detect leaked API keys, GitHub PATs, LLM credentials, payment gateway secrets, private keys, and database URIs across staged diffs, working trees, and historical Git commits.

## Key Engineering Features

- **Zero External Dependencies:** Built 100% on the Python 3 standard library (`re`, `math`, `hashlib`, `subprocess`, `dataclasses`, `unittest`) — runs natively on Android Termux, Linux, macOS, and CI runners without `pip install`.
- **Three Audit Modes:**
  - **Directory Scan (`shield.py .`):** Recursively audits source files with size bounds and binary/lockfile exclusions.
  - **Git Pre-Commit Guard (`shield.py --staged`):** Scans only staged diff additions (`git diff --cached`) and blocks commits on findings (`exit code 1`).
  - **Git Commit History Forensics (`shield.py --history 50`):** Inspects past commits (`git log -p`) to uncover secrets accidentally committed earlier.
- **SHA-256 Baseline Allowlist (`--write-baseline`):** Stores deterministic SHA-256 fingerprints (`secret-shield.baseline.json`) without saving plaintext secrets, suppressing legacy accepted findings while catching any new leaks.
- **GitHub Code Scanning SARIF & JSON Output (`--format sarif | json`):** Integrates directly into GitHub Actions security tabs and automated CI/CD pipelines.

## Quick Start (Termux / Linux)

Audit the current directory:

    python3 shield.py .

Audit the last 25 Git commits:

    python3 shield.py --history 25

Install automatic pre-commit protection into any Git repository:

    python3 shield.py /path/to/repo --install-hook

Generate SARIF v2.1.0 report for GitHub Security tab:

    python3 shield.py . --format sarif > results.sarif

## Running Tests

    python3 -m unittest discover -s tests -v

## License

MIT
