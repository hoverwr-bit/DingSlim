#!/usr/bin/env python3
"""Zero-leak privacy & secret audit gate for DingSlim repository.

Scans every text file in the repository to block:
- Personal home directory paths (/Users/<name>/, /home/<name>/, C:\\Users\\<name>\\)
- Private LAN & Tailscale IP addresses
- API tokens, GitHub PATs, PEM private keys, and 64-hex raw secrets
- Optional extra blocked terms passed via env DINGSLIM_AUDIT_EXTRA_TERMS (comma-separated)
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "dist", "build", ".pytest_cache"}
SKIP_EXTS = {".png", ".jpg", ".jpeg", ".icns", ".ico", ".sqlite", ".sqlite3", ".db", ".pyc", ".woff2"}

RULES: list[tuple[str, re.Pattern[str]]] = [
    ("personal_home_path", re.compile(r"(?:/Users/|/home/)(?!<user>|example|runner)[a-zA-Z0-9._-]+/")),
    ("windows_personal_path", re.compile(r"(?i)C:\\Users\\(?!<user>|Name|example|runner)[a-zA-Z0-9._-]+\\")),
    ("tailscale_ip", re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b")),
    ("private_lan_ip", re.compile(r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("api_secret_token", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("hex64_secret", re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")),
]


def _extra_terms() -> list[str]:
    raw = os.environ.get("DINGSLIM_AUDIT_EXTRA_TERMS", "")
    return [t.strip().lower() for t in raw.split(",") if t.strip()]


def _is_test_synthetic(rel_path: str, line: str) -> bool:
    if not rel_path.startswith("tests/"):
        return False
    low = line.lower()
    return "synthetic" in low or "fixture" in low or "dummy" in low


def audit_text(text: str, rel_path: str, extra_terms: list[str] | None = None) -> list[dict[str, str | int]]:
    findings: list[dict[str, str | int]] = []
    terms = extra_terms if extra_terms is not None else _extra_terms()
    low_text = text.lower()
    for term in terms:
        if term in low_text:
            findings.append({"file": rel_path, "line": 0, "rule": "extra_blocked_term"})
    for lineno, line in enumerate(text.splitlines(), 1):
        for rule_name, pattern in RULES:
            if pattern.search(line):
                if rule_name == "hex64_secret" and _is_test_synthetic(rel_path, line):
                    continue
                findings.append({"file": rel_path, "line": lineno, "rule": rule_name})
    return findings


def audit_repo(root: Path = ROOT, extra_terms: list[str] | None = None) -> list[dict[str, str | int]]:
    findings: list[dict[str, str | int]] = []
    terms = extra_terms if extra_terms is not None else _extra_terms()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in sorted(filenames):
            path = Path(dirpath) / fname
            if path.suffix.lower() in SKIP_EXTS:
                continue
            rel = path.relative_to(root).as_posix()
            if rel == "scripts/privacy_audit.py":
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            findings.extend(audit_text(text, rel, extra_terms=terms))
    return findings


def main() -> int:
    findings = audit_repo()
    if findings:
        print(f"[PRIVACY AUDIT FAILED] {len(findings)} finding(s):", file=sys.stderr)
        for f in findings:
            print(f"  - {f['file']}:{f['line']} [{f['rule']}]", file=sys.stderr)
        return 1
    print("[PRIVACY AUDIT PASSED] 0 sensitive findings across repository.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
