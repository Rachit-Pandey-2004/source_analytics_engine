"""
OSV.dev integration — optional enrichment for dependency vulnerability data.

Behavior:
  - Uses the free OSV.dev batch API (no auth required)
  - Results are cached to disk so subsequent runs are instant
  - Falls back gracefully if network is unavailable
  - Can be disabled entirely via DISABLE_OSV=1 env var

Cache path: .cache/osv/ relative to DB_PATH directory
"""
import json
import logging
import os
import hashlib
import urllib.request
import urllib.error
from pathlib import Path
from typing import Optional

from Analyzer.dependencies.models import DependencyInfo, VulnerabilityInfo
from GitEye.config import DB_PATH

log = logging.getLogger(__name__)

_OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
_CACHE_DIR = Path(DB_PATH).parent / ".cache" / "osv"
_SEVERITY_MAP = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MODERATE": "MEDIUM",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
}

_ECOSYSTEM_MAP = {
    "pip": "PyPI",
    "npm": "npm",
    "cargo": "crates.io",
    "go": "Go",
    "maven": "Maven",
}


def _cache_key(name: str, version: str, ecosystem: str) -> str:
    raw = f"{ecosystem}:{name}:{version}"
    return hashlib.sha1(raw.encode()).hexdigest()


def _load_cache(key: str) -> Optional[list]:
    path = _CACHE_DIR / f"{key}.json"
    if path.exists():
        try:
            return json.loads(path.read_text())
        except Exception:
            pass
    return None


def _save_cache(key: str, data: list) -> None:
    _CACHE_DIR.mkdir(parents=True, exist_ok=True)
    path = _CACHE_DIR / f"{key}.json"
    try:
        path.write_text(json.dumps(data))
    except Exception as exc:
        log.debug("Could not write OSV cache: %s", exc)


def _parse_severity(vuln: dict) -> str:
    # Try database_specific.severity first (GHSA format)
    for db in vuln.get("database_specific", {}).values():
        if isinstance(db, str) and db.upper() in _SEVERITY_MAP:
            return _SEVERITY_MAP[db.upper()]
    # Try CVSS severity
    for sev in vuln.get("severity", []):
        score = sev.get("score", "")
        if "CRITICAL" in score:
            return "CRITICAL"
        if "HIGH" in score:
            return "HIGH"
        if "MEDIUM" in score or "MODERATE" in score:
            return "MEDIUM"
        if "LOW" in score:
            return "LOW"
    return "UNKNOWN"


def _parse_fixed_version(vuln: dict, ecosystem_osv: str) -> str:
    for affected in vuln.get("affected", []):
        if affected.get("package", {}).get("ecosystem") == ecosystem_osv:
            for rng in affected.get("ranges", []):
                for event in rng.get("events", []):
                    if "fixed" in event:
                        return event["fixed"]
    return ""


def _batch_query(queries: list[dict]) -> list[dict]:
    """Send a batch query to OSV API and return raw results list."""
    payload = json.dumps({"queries": queries}).encode()
    req = urllib.request.Request(
        _OSV_BATCH_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read())
            return data.get("results", [])
    except urllib.error.URLError as exc:
        log.warning("OSV API unavailable: %s", exc)
        return []
    except Exception as exc:
        log.warning("OSV query failed: %s", exc)
        return []


def enrich_vulnerabilities(deps: list[DependencyInfo]) -> bool:
    """
    Query OSV.dev for vulnerabilities for all deps.
    Returns True if OSV was reachable, False if offline/disabled.
    Mutates deps in-place by appending VulnerabilityInfo objects.
    """
    if os.environ.get("DISABLE_OSV", "").lower() in ("1", "true", "yes"):
        log.info("OSV enrichment disabled via DISABLE_OSV env var")
        return False

    # Split into cached and uncached
    uncached: list[tuple[int, DependencyInfo, str]] = []  # (index, dep, cache_key)
    cached_results: dict[int, list] = {}

    for i, dep in enumerate(deps):
        if not dep.version:
            continue  # can't look up without a version
        osv_eco = _ECOSYSTEM_MAP.get(dep.ecosystem)
        if not osv_eco:
            continue
        key = _cache_key(dep.name, dep.version, dep.ecosystem)
        cached = _load_cache(key)
        if cached is not None:
            cached_results[i] = cached
        else:
            uncached.append((i, dep, key))

    # Apply cached results
    for i, raw_vulns in cached_results.items():
        _apply_vulns(deps[i], raw_vulns)

    if not uncached:
        return True  # everything was cached

    # Batch query OSV
    queries = []
    for _, dep, _ in uncached:
        osv_eco = _ECOSYSTEM_MAP[dep.ecosystem]
        query: dict = {"package": {"name": dep.name, "ecosystem": osv_eco}}
        if dep.version:
            query["version"] = dep.version
        queries.append(query)

    log.info("Querying OSV.dev for %d packages…", len(queries))
    batch_results = _batch_query(queries)

    if not batch_results:
        return False  # offline

    for (i, dep, key), result in zip(uncached, batch_results):
        raw_vulns = result.get("vulns", [])
        _save_cache(key, raw_vulns)
        _apply_vulns(dep, raw_vulns)

    return True


def _apply_vulns(dep: DependencyInfo, raw_vulns: list[dict]) -> None:
    osv_eco = _ECOSYSTEM_MAP.get(dep.ecosystem, dep.ecosystem)
    for v in raw_vulns:
        dep.vulnerabilities.append(VulnerabilityInfo(
            cve_id=v.get("id", "UNKNOWN"),
            severity=_parse_severity(v),
            summary=v.get("summary", "No summary available")[:200],
            fixed_version=_parse_fixed_version(v, osv_eco),
        ))
