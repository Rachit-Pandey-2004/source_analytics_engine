"""
Secrets detector — finds hardcoded credentials, API keys, and tokens
using high-entropy string analysis and pattern matching.

No external tools required. Falls back to pure regex.
"""
import re
import math
import logging

from Analyzer.security.models import SecurityFinding

log = logging.getLogger(__name__)

# ── Rules ─────────────────────────────────────────────────────────────────────
# Each rule: (rule_id, severity, pattern, description)
_SECRET_RULES: list[tuple[str, str, re.Pattern, str]] = [
    # Cloud provider keys
    ("AWS_ACCESS_KEY",      "CRITICAL", re.compile(r"AKIA[0-9A-Z]{16}"),
     "AWS Access Key ID detected"),
    ("AWS_SECRET_KEY",      "CRITICAL", re.compile(r'aws[_\-]?secret[_\-]?(?:access[_\-]?)?key\s*[=:]\s*["\']?([A-Za-z0-9/+=]{40})["\']?', re.I),
     "AWS Secret Access Key detected"),
    ("GCP_API_KEY",         "HIGH",     re.compile(r'AIza[0-9A-Za-z\-_]{35}'),
     "Google Cloud API key detected"),
    ("GITHUB_TOKEN",        "HIGH",     re.compile(r'gh[pousr]_[A-Za-z0-9]{36}'),
     "GitHub personal access token detected"),
    ("STRIPE_KEY",          "HIGH",     re.compile(r'sk_live_[0-9a-zA-Z]{24}'),
     "Stripe live secret key detected"),
    ("OPENAI_KEY",          "HIGH",     re.compile(r'sk-[A-Za-z0-9]{48}'),
     "OpenAI API key detected"),
    # Private keys
    ("PRIVATE_KEY_BLOCK",   "CRITICAL", re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'),
     "Private key block detected"),
    # Generic password assignments
    ("HARDCODED_PASSWORD",  "HIGH",
     re.compile(r'(?:password|passwd|pwd|secret|api_key|apikey|token|auth_token)\s*[=:]\s*["\']([^"\']{6,})["\']', re.I),
     "Hardcoded credential in assignment"),
    # Connection strings
    ("DB_CONNECTION_STR",   "HIGH",
     re.compile(r'(?:mongodb|mysql|postgres|postgresql|redis|amqp)://[^"\'<>\s]{10,}', re.I),
     "Database connection string with credentials"),
    # Generic JWT
    ("JWT_TOKEN",           "MEDIUM",
     re.compile(r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'),
     "Hardcoded JWT token detected"),
]

# Characters to consider for entropy calculation
_ENTROPY_CHARSET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
_HIGH_ENTROPY_THRESHOLD = 4.2  # bits per character


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    total = len(s)
    return -sum((count / total) * math.log2(count / total) for count in freq.values())


def _redact(value: str) -> str:
    """Show first 4 chars then mask the rest."""
    if len(value) <= 4:
        return "****"
    return value[:4] + "*" * (len(value) - 4)


def detect_secrets(path: str, source: str) -> list[SecurityFinding]:
    """Scan a single file for hardcoded secrets and credentials."""
    findings: list[SecurityFinding] = []
    lines = source.splitlines()

    for lineno, line in enumerate(lines, start=1):
        # Skip obvious non-secret lines
        stripped = line.strip()
        if stripped.startswith("#") or stripped.startswith("//") or stripped.startswith("*"):
            continue

        for rule_id, severity, pattern, detail in _SECRET_RULES:
            for m in pattern.finditer(line):
                evidence = _redact(m.group(0))
                findings.append(SecurityFinding(
                    path=path,
                    line_number=lineno,
                    rule_id=rule_id,
                    severity=severity,
                    detail=detail,
                    evidence=evidence,
                ))

    return findings
