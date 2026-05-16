"""
Data models for Dependency Analytics.
"""
from dataclasses import dataclass, field


@dataclass
class VulnerabilityInfo:
    """A single known CVE / advisory linked to a package."""
    cve_id: str          # e.g. "CVE-2023-32681" or OSV id "GHSA-xxxx"
    severity: str        # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN"
    summary: str
    fixed_version: str   # empty string if no fix yet


@dataclass
class DependencyInfo:
    """Represents a single declared or detected dependency."""
    name: str
    version: str                   # declared version string (may be empty for lock-less manifests)
    ecosystem: str                 # "pip" | "npm" | "cargo" | "go" | "maven"
    is_dev: bool = False           # devDependency / test-only
    usage_count: int = 0           # how many source files import this package
    is_unused: bool = False        # declared but never imported
    vulnerabilities: list[VulnerabilityInfo] = field(default_factory=list)

    @property
    def severity_score(self) -> int:
        """Highest severity ordinal across all CVEs (for sorting)."""
        order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
        if not self.vulnerabilities:
            return 0
        return max(order.get(v.severity, 0) for v in self.vulnerabilities)


@dataclass
class DependencyReport:
    """Rolled-up result from the dependency scanner."""
    ecosystem_totals: dict[str, int] = field(default_factory=dict)  # {"pip": 8, "npm": 4}
    dependencies: list[DependencyInfo] = field(default_factory=list)
    osv_available: bool = False    # whether OSV enrichment ran

    @property
    def total(self) -> int:
        return len(self.dependencies)

    @property
    def vulnerable(self) -> list[DependencyInfo]:
        return [d for d in self.dependencies if d.vulnerabilities]

    @property
    def unused(self) -> list[DependencyInfo]:
        return [d for d in self.dependencies if d.is_unused]
