"""
Data models for Security Analytics.
"""
from dataclasses import dataclass, field


_SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


@dataclass
class SecurityFinding:
    """A single detected security issue."""
    path: str
    line_number: int
    rule_id: str        # e.g. "HARDCODED_SECRET", "SQL_INJECTION"
    severity: str       # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO"
    detail: str         # human-readable description
    evidence: str       # the actual code snippet (redacted for secrets)
    source: str = "python"  # "python" | "semgrep" | "gitleaks"

    @property
    def severity_score(self) -> int:
        return _SEVERITY_ORDER.get(self.severity, 0)


@dataclass
class SecurityReport:
    """Rolled-up result from the security scanner."""
    findings: list[SecurityFinding] = field(default_factory=list)
    tools_used: list[str] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.findings)

    @property
    def by_severity(self) -> dict[str, int]:
        counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    @property
    def attack_surface_score(self) -> int:
        """
        Simple weighted score:
        CRITICAL=10, HIGH=5, MEDIUM=2, LOW=1
        Max 100 (clipped).
        """
        weights = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1, "INFO": 0}
        raw = sum(weights.get(f.severity, 0) for f in self.findings)
        return min(raw, 100)
