"""Lightweight local secret scan (pattern-based; Gitleaks runs in CI).

This is a backstop, not a substitute for Gitleaks/Trivy. It must never print
the matched secret material — only file, line, and pattern family.
"""

from __future__ import annotations

import re
from pathlib import Path

PATTERNS: dict[str, re.Pattern[str]] = {
    "private-key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "github-token": re.compile(r"(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})"),
    "aws-access-key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "generic-assignment": re.compile(
        r"(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|client[_-]?secret)\s*[:=]\s*['\"][A-Za-z0-9_\-]{24,}['\"]"
    ),
}

SKIP_DIRS = {".git", "__pycache__", ".venv", "node_modules", "evidence"}
SKIP_SUFFIXES = {".png", ".jpg", ".pdf", ".zip", ".lock", ".db", ".sqlite"}


def scan_paths(paths: list[Path]) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    for root in paths:
        files = [root] if root.is_file() else [p for p in root.rglob("*") if p.is_file()]
        for path in files:
            if any(part in SKIP_DIRS for part in path.parts):
                continue
            if path.suffix.lower() in SKIP_SUFFIXES or path.name == ".env":
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for lineno, line in enumerate(text.splitlines(), 1):
                if ".env.example" in str(path):
                    continue
                for family, pattern in PATTERNS.items():
                    if pattern.search(line):
                        findings.append({"file": str(path), "line": lineno, "family": family})
    return findings
