"""
Analyzer runner — orchestrates the full GitEye → Analyze → Persist pipeline.

Hybrid lazy/eager mode:
  - Lazy (default): only analyse files already in the blob cache.
  - Eager (--fetch): fetch every un-cached file from GitHub before analysing.

Public API (called from GitEye/main.py cmd_analyze):
    runner = AnalyzerRunner(owner, repo, branch, eager=False)
    results = runner.run()
    # results = {
    #   "repo":   { total_files, total_loc, avg_cyclomatic_complexity,
    #               avg_maintainability_index, duplicate_percentage },
    #   "files":  [ {path, language, loc, cyclomatic_complexity,
    #                maintainability_index, …}, … ],
    #   "smells": [ {path, smell_type, line_number, detail}, … ],
    # }
"""
import logging
from typing import Optional

from GitEye.database import list_files, repo_is_ingested
from GitEye.client import ingest_repo, fetch_file_content, fetch_raw_file
from GitEye.blob import blob_exists, load_blob_text

from Analyzer.core.ignore import should_ignore
from Analyzer.core.languages import detect_language, LanguageConfig
from Analyzer.code_quality.models import FileMetrics, BaseAnalyzer
from Analyzer.code_quality.parsers.python_analyzer import PythonAnalyzer
from Analyzer.code_quality.parsers.treesitter_analyzer import TreeSitterAnalyzer
from Analyzer.code_quality.duplicate import compute_duplicates
from Analyzer.code_quality.maintainability import maintainability_index
from Analyzer.time_complexity.estimator import ComplexityEstimator
from Analyzer.database import (
    init_metrics_db, upsert_file_metrics,
    upsert_code_smells, upsert_repo_metrics,
    upsert_inefficiencies,
    get_file_metrics, get_code_smells, get_inefficiencies,
    upsert_dependencies, get_dependencies, get_vulnerabilities,
    upsert_security_findings, get_security_findings,
)

log = logging.getLogger(__name__)


class AnalyzerRunner:

    def __init__(self, owner: str, repo: str, branch: str = None,
                 eager: bool = False, features: list[str] = None):
        self.owner  = owner
        self.repo   = repo
        self.branch = branch  # may be None — resolved lazily during run()
        self.eager  = eager
        self.features = features if features else ["code", "complexity"]
        self._repo_key = f"{owner}/{repo}"
        self.complexity_estimator = ComplexityEstimator()
        self._file_map: dict[str, str] = {}  # path → source, populated during run

    # ── Entry point ───────────────────────────────────────────────────────────

    def run(self) -> dict:
        init_metrics_db()

        # Ensure the repo has been ingested (at least the tree metadata).
        # ingest_repo resolves branch → SHA and returns the canonical name.
        if not repo_is_ingested(self._repo_key, self.branch or ""):
            log.info("Repo not ingested yet — running ingest first…")
            summary = ingest_repo(self.owner, self.repo, self.branch)
            self.branch = summary["branch"]  # update to resolved branch name
        else:
            # Already ingested: resolve branch name if not yet set
            if not self.branch:
                from GitEye.client import get_default_branch
                self.branch = get_default_branch(self.owner, self.repo)

        rows   = list_files(self._repo_key, self.branch)
        log.info("Found %d stored files in metadata", len(rows))

        metrics: list[FileMetrics] = []

        for row in rows:
            path = row["path"]
            sha  = row["sha"]

            # ── Ignore check ──────────────────────────────────────────────────
            if should_ignore(path):
                log.debug("Ignored: %s", path)
                continue

            # ── Source acquisition (lazy / eager) ─────────────────────────────
            source = self._get_source(path, sha)
            if source is None:
                continue

            # Store ALL files in file map (deps/security need manifests too)
            self._file_map[path] = source

            lang_cfg = detect_language(path)
            if lang_cfg is None:
                log.debug("No parser for: %s", path)
                continue

            # ── Analysis ──────────────────────────────────────────────────────
            if "code" in self.features:
                fm = self._analyze_file(path, source, lang_cfg)
            else:
                # Basic metrics only
                fm = _LinesOnlyAnalyzer(path, source, lang_cfg.name, lang_cfg).analyze()
                
            if fm is None:
                continue

            # ── Time Complexity Estimation ────────────────────────────────────
            if "complexity" in self.features:
                # We fetch complexity results for the functions and aggregate them for the file
                # Simple heuristic: we take the worst complexity found, or aggregate them
                complexity_results = self.complexity_estimator.analyze(source.encode("utf-8"), lang_cfg)
                if complexity_results:
                    # Find worst complexity (very naive: O(n^x) > O(n log n) > O(n) > O(1))
                    # For now, just take the first one or worst confidence
                    worst_res = max(complexity_results, key=lambda x: x.max_loop_depth)
                    fm.estimated_complexity = worst_res.estimated_complexity
                    fm.estimated_space_complexity = worst_res.estimated_space_complexity
                    fm.complexity_confidence = worst_res.confidence
                    fm.complexity_reason = "; ".join(worst_res.reason)
                    fm.inefficiencies = worst_res.inefficiencies

            # ── Maintainability index (needs tokens + CC + LOC) ───────────────
            if "code" in self.features:
                maintainability_index(fm)

            metrics.append(fm)
            log.debug("Analysed: %s  MI=%.1f  CC=%.1f",
                      path, fm.maintainability_index, fm.cyclomatic_complexity)

        if not metrics:
            log.warning("No files were analysed for %s@%s", self._repo_key, self.branch)
            return {"repo": self._empty_repo_stats(), "files": [], "smells": []}

        # ── Cross-file duplicate detection ────────────────────────────────────
        if "code" in self.features:
            log.info("Running cross-file duplicate detection on %d files…", len(metrics))
            compute_duplicates(metrics)

        # ── Persist all metrics ───────────────────────────────────────────────
        for fm in metrics:
            upsert_file_metrics(self._repo_key, self.branch, fm)
            upsert_code_smells(self._repo_key, self.branch, fm)
            upsert_inefficiencies(self._repo_key, self.branch, fm)

        # ── Repo-level rollup ─────────────────────────────────────────────────
        total_files = len(metrics)
        total_loc   = sum(m.loc for m in metrics)
        total_funcs = sum(m.function_count for m in metrics)
        avg_func_len = sum(m.avg_function_length * m.function_count for m in metrics) / total_funcs if total_funcs > 0 else 0
        avg_cc      = sum(m.cyclomatic_complexity for m in metrics) / total_files
        avg_mi      = sum(m.maintainability_index for m in metrics) / total_files
        avg_dup     = sum(m.duplicate_percentage for m in metrics) / total_files

        upsert_repo_metrics(
            self._repo_key, self.branch,
            total_files, total_loc, avg_cc, avg_mi, avg_dup,
        )

        # ── Dependency Analytics ──────────────────────────────────────────────
        dep_report = None
        if "deps" in self.features:
            from Analyzer.dependencies.scanner import scan_manifests, detect_manifest
            from Analyzer.dependencies.graph import compute_usage
            from Analyzer.dependencies.osv import enrich_vulnerabilities
            log.info("Running dependency analytics…")

            # Fetch common manifest files that are not source files (not in file_map yet)
            _MANIFEST_CANDIDATES = [
                # Python
                "requirements.txt", "requirements-dev.txt", "requirements-prod.txt",
                "pyproject.toml",
                # Node.js
                "package.json", "frontend/package.json",
                # Go
                "go.mod",
                # Rust
                "Cargo.toml",
                # Maven / Gradle (Java, Kotlin)
                "pom.xml", "build.gradle", "build.gradle.kts",
                # Ruby
                "Gemfile",
                # C / C++ build tools
                "CMakeLists.txt", "conanfile.txt", "conanfile.py",
                "vcpkg.json", "meson.build",
                # Swift Package Manager
                "Package.swift",
                # Backend/frontend subdirs
                "backend/requirements.txt", "backend/pyproject.toml",
                "backend/Gemfile", "backend/build.gradle",
                "backend/CMakeLists.txt", "backend/conanfile.txt",
            ]
            for mpath in _MANIFEST_CANDIDATES:
                if mpath not in self._file_map and detect_manifest(mpath):
                    try:
                        src = fetch_raw_file(self.owner, self.repo, mpath, self.branch)
                        if src:
                            self._file_map[mpath] = src
                            log.info("Fetched manifest: %s", mpath)
                    except Exception:
                        pass  # file doesn't exist in repo — that's fine

            deps = scan_manifests(self._file_map)
            compute_usage(deps, self._file_map)
            osv_ok = enrich_vulnerabilities(deps)
            upsert_dependencies(self._repo_key, self.branch, deps)
            from Analyzer.dependencies.models import DependencyReport
            dep_report = DependencyReport(osv_available=osv_ok)
            for d in deps:
                dep_report.ecosystem_totals[d.ecosystem] = dep_report.ecosystem_totals.get(d.ecosystem, 0) + 1
                dep_report.dependencies.append(d)

        # ── Security Analytics ────────────────────────────────────────────────
        sec_report = None
        if "security" in self.features:
            from Analyzer.security.scanner import SecurityScanner
            log.info("Running security analytics…")
            scanner = SecurityScanner()
            sec_report = scanner.scan(self._file_map)
            upsert_security_findings(self._repo_key, self.branch, sec_report.findings)

        # ── Build return value ────────────────────────────────────────────────
        file_rows   = get_file_metrics(self._repo_key, self.branch)
        smell_rows  = get_code_smells(self._repo_key, self.branch)
        ineff_rows  = get_inefficiencies(self._repo_key, self.branch)
        dep_rows    = get_dependencies(self._repo_key, self.branch) if "deps" in self.features else []
        vuln_rows   = get_vulnerabilities(self._repo_key, self.branch) if "deps" in self.features else []
        sec_rows    = get_security_findings(self._repo_key, self.branch) if "security" in self.features else []

        return {
            "repo": {
                "total_files":               total_files,
                "total_loc":                 total_loc,
                "total_functions":           total_funcs,
                "avg_function_length":       round(avg_func_len, 2),
                "avg_cyclomatic_complexity": round(avg_cc, 2),
                "avg_maintainability_index": round(avg_mi, 2),
                "duplicate_percentage":      round(avg_dup, 2),
            },
            "files":          [dict(r) for r in file_rows],
            "smells":         [dict(r) for r in smell_rows],
            "inefficiencies": [dict(r) for r in ineff_rows],
            "dep_report":     dep_report,
            "dependencies":   [dict(r) for r in dep_rows],
            "vulnerabilities":[dict(r) for r in vuln_rows],
            "sec_report":     sec_report,
            "security":       [dict(r) for r in sec_rows],
        }

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _get_source(self, path: str, sha: str) -> Optional[str]:
        """
        Lazy-first: serve from blob cache.
        Eager: fetch from GitHub if not cached (when self.eager=True).
        """
        if blob_exists(sha):
            return load_blob_text(sha)

        if not self.eager:
            log.debug("Cache miss (lazy mode — skipping): %s", path)
            return None

        try:
            log.debug("Eager fetch: %s", path)
            return fetch_file_content(self.owner, self.repo, path, self.branch)
        except Exception as exc:
            log.warning("Could not fetch %s: %s", path, exc)
            return None

    def _analyze_file(
        self, path: str, source: str, lang_cfg: LanguageConfig
    ) -> Optional[FileMetrics]:
        try:
            analyzer: BaseAnalyzer
            if lang_cfg.parser == "ast":
                analyzer = PythonAnalyzer(path, source, lang_cfg.name)
            elif lang_cfg.parser == "tree-sitter":
                analyzer = TreeSitterAnalyzer(path, source, lang_cfg.name, lang_cfg)
            else:
                # lines-only (Kotlin, C#, Swift, Shell, Markdown, …)
                analyzer = _LinesOnlyAnalyzer(path, source, lang_cfg.name, lang_cfg)

            return analyzer.analyze()
        except Exception as exc:
            log.error("Analysis failed for %s: %s", path, exc)
            return None

    @staticmethod
    def _empty_repo_stats() -> dict:
        return {
            "total_files": 0, "total_loc": 0,
            "avg_cyclomatic_complexity": 0.0,
            "avg_maintainability_index": 0.0,
            "duplicate_percentage": 0.0,
        }


# ── Lines-only fallback analyzer ──────────────────────────────────────────────

class _LinesOnlyAnalyzer(BaseAnalyzer):
    """Minimal analyzer for languages with no structural parser."""

    def __init__(self, path: str, source: str, language: str,
                 lang_cfg: LanguageConfig):
        super().__init__(path, source, language)
        self._comment_prefix = lang_cfg.comment_prefix

    def analyze(self) -> FileMetrics:
        m = self._lines_only_metrics(self._comment_prefix)
        # Tokenize by splitting on whitespace for duplicate detection
        m.tokens = self.source.split()
        return m
