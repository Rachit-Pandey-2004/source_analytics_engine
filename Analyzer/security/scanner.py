"""
Security scanner facade.

Orchestrates all detectors against each file. Supports:
  1. Built-in pure-Python detectors (always run)
  2. Optional CLI tool adapters (Semgrep, Gitleaks) — silently skipped if not installed

Adapter contract:
  Each adapter is a function: (file_map: dict[str, str]) -> list[SecurityFinding]
"""
import logging
import os
import shutil
import subprocess
import json
import tempfile
from pathlib import Path
from typing import Callable

from Analyzer.security.models import SecurityFinding, SecurityReport
from Analyzer.security.detectors.secrets import detect_secrets
from Analyzer.security.detectors.code_patterns import detect_code_patterns

log = logging.getLogger(__name__)

# ── File extension filter for security scanning ───────────────────────────────
_SCANNABLE_EXTS = {
    # Python
    ".py",
    # JavaScript / TypeScript
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
    # JVM
    ".java", ".kt", ".kts",
    # Systems
    ".go", ".rs", ".c", ".h", ".cpp", ".hpp", ".cc", ".cxx",
    # Scripting
    ".rb", ".php", ".swift",
    # C#
    ".cs",
    # Shell
    ".sh", ".bash", ".zsh",
    # Config / data (for secret scanning)
    ".env", ".yaml", ".yml", ".toml", ".json", ".xml",
}

# ── Optional CLI adapters ─────────────────────────────────────────────────────

def _run_semgrep(file_map: dict[str, str]) -> list[SecurityFinding]:
    """
    Run Semgrep with the p/security ruleset if available.
    Writes files to a temp dir, runs semgrep, parses JSON output.
    """
    if not shutil.which("semgrep"):
        log.debug("Semgrep not found — skipping")
        return []

    findings: list[SecurityFinding] = []
    with tempfile.TemporaryDirectory(prefix="sae_semgrep_") as tmpdir:
        tmp = Path(tmpdir)
        # Write all files into temp dir preserving relative paths
        for path, source in file_map.items():
            out = tmp / path
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(source, errors="replace")

        try:
            result = subprocess.run(
                ["semgrep", "--config=p/security", "--json", "--quiet", str(tmp)],
                capture_output=True, text=True, timeout=120,
            )
            data = json.loads(result.stdout or "{}")
            for res in data.get("results", []):
                rel_path = str(Path(res["path"]).relative_to(tmp))
                findings.append(SecurityFinding(
                    path=rel_path,
                    line_number=res.get("start", {}).get("line", 0),
                    rule_id=res.get("check_id", "SEMGREP").split(".")[-1].upper(),
                    severity=_map_semgrep_severity(res.get("extra", {}).get("severity", "")),
                    detail=res.get("extra", {}).get("message", ""),
                    evidence=res.get("extra", {}).get("lines", "")[:120],
                    source="semgrep",
                ))
        except subprocess.TimeoutExpired:
            log.warning("Semgrep timed out")
        except Exception as exc:
            log.warning("Semgrep failed: %s", exc)

    log.info("Semgrep found %d findings", len(findings))
    return findings


def _map_semgrep_severity(sev: str) -> str:
    return {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}.get(sev.upper(), "MEDIUM")


def _run_gitleaks(file_map: dict[str, str]) -> list[SecurityFinding]:
    """
    Run Gitleaks detect on a temp directory if available.
    """
    if not shutil.which("gitleaks"):
        log.debug("Gitleaks not found — skipping")
        return []

    findings: list[SecurityFinding] = []
    with tempfile.TemporaryDirectory(prefix="sae_gitleaks_") as tmpdir:
        tmp = Path(tmpdir)
        for path, source in file_map.items():
            out = tmp / path
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(source, errors="replace")

        try:
            result = subprocess.run(
                ["gitleaks", "detect", "--source", str(tmp), "--report-format", "json",
                 "--report-path", str(tmp / "report.json"), "--no-git", "--exit-code", "0"],
                capture_output=True, text=True, timeout=60,
            )
            report_path = tmp / "report.json"
            if report_path.exists():
                data = json.loads(report_path.read_text() or "[]")
                for item in (data or []):
                    rel_path = str(Path(item.get("File", "")).relative_to(tmp)) if item.get("File") else "unknown"
                    findings.append(SecurityFinding(
                        path=rel_path,
                        line_number=item.get("StartLine", 0),
                        rule_id=item.get("RuleID", "GITLEAKS_SECRET").upper(),
                        severity="HIGH",
                        detail=item.get("Description", "Secret detected by Gitleaks"),
                        evidence="**** (redacted by Gitleaks)",
                        source="gitleaks",
                    ))
        except subprocess.TimeoutExpired:
            log.warning("Gitleaks timed out")
        except Exception as exc:
            log.warning("Gitleaks failed: %s", exc)

    log.info("Gitleaks found %d findings", len(findings))
    return findings


# ── Main scanner ──────────────────────────────────────────────────────────────

class SecurityScanner:
    """
    Orchestrates built-in and optional CLI-based security scanning.

    Built-in detectors always run.
    CLI adapters (Semgrep, Gitleaks) are attempted if the tool is on PATH.
    """

    def __init__(self, use_semgrep: bool = True, use_gitleaks: bool = True):
        self._use_semgrep = use_semgrep
        self._use_gitleaks = use_gitleaks

    def scan(self, file_map: dict[str, str]) -> SecurityReport:
        """
        Scan all files and return a SecurityReport.

        file_map: {relative_path: source_text}
        """
        report = SecurityReport()
        all_findings: list[SecurityFinding] = []

        # ── Built-in detectors (always run) ───────────────────────────────────
        report.tools_used.append("built-in")
        for path, source in file_map.items():
            ext = Path(path).suffix.lower()
            if ext not in _SCANNABLE_EXTS:
                continue
            all_findings.extend(detect_secrets(path, source))
            all_findings.extend(detect_code_patterns(path, source))

        # ── Optional CLI adapters ──────────────────────────────────────────────
        if self._use_semgrep:
            semgrep_findings = _run_semgrep(file_map)
            if semgrep_findings:
                report.tools_used.append("semgrep")
                all_findings.extend(semgrep_findings)

        if self._use_gitleaks:
            gitleaks_findings = _run_gitleaks(file_map)
            if gitleaks_findings:
                report.tools_used.append("gitleaks")
                all_findings.extend(gitleaks_findings)

        # ── Deduplicate (same path + line + rule) ─────────────────────────────
        seen: set[tuple] = set()
        for f in all_findings:
            key = (f.path, f.line_number, f.rule_id)
            if key not in seen:
                seen.add(key)
                report.findings.append(f)

        # Sort: CRITICAL first
        report.findings.sort(key=lambda f: (-f.severity_score, f.path, f.line_number))
        return report
