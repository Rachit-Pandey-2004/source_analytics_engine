#!/usr/bin/env python3
"""
GitEye CLI — entry point.

Usage (from project root):
  python -m GitEye.main ingest  <owner/repo> [--branch BRANCH]
  python -m GitEye.main fetch   <owner/repo> <path> [--branch BRANCH]
  python -m GitEye.main analyze <owner/repo> [--branch BRANCH] [--fetch]
"""
import sys
import logging
import argparse
from pathlib import Path

# Ensure project root is on sys.path when invoked directly
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from GitEye.database import init_db
from GitEye.client import ingest_repo, fetch_file_content

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("giteye")


# ── Helpers ───────────────────────────────────────────────────────────────────

def _split_repo(repo_str: str) -> tuple[str, str]:
    parts = repo_str.split("/", 1)
    if len(parts) != 2 or not all(parts):
        raise SystemExit(f"[error] Expected <owner>/<repo>, got: {repo_str!r}")
    return parts[0], parts[1]


# ── Command handlers ──────────────────────────────────────────────────────────

def cmd_ingest(args: argparse.Namespace) -> None:
    owner, repo = _split_repo(args.repo)
    init_db()
    
    branch = args.branch
    if not branch:
        from GitEye.client import get_default_branch
        branch = get_default_branch(owner, repo)
        
    summary = ingest_repo(owner, repo, branch)
    print(
        f"\n✓  Ingestion complete — {args.repo} @ {branch}\n"
        f"   Ingested : {summary['ingested']}\n"
        f"   Skipped  : {summary['skipped']}\n"
        f"   Total    : {summary['total']}\n"
    )


def cmd_fetch(args: argparse.Namespace) -> None:
    owner, repo = _split_repo(args.repo)
    init_db()
    
    branch = args.branch
    if not branch:
        from GitEye.client import get_default_branch
        branch = get_default_branch(owner, repo)
        
    content = fetch_file_content(owner, repo, args.path, branch)
    print(content)


def cmd_analyze(args: argparse.Namespace) -> None:
    # Imported lazily to avoid loading heavy deps for ingest/fetch commands
    from Analyzer.runner import AnalyzerRunner

    owner, repo = _split_repo(args.repo)
    init_db()
    features = getattr(args, "feature_list", ["code", "complexity"])
    runner = AnalyzerRunner(owner, repo, args.branch, eager=args.fetch, features=features)
    results = runner.run()

    repo_stats = results["repo"]
    files      = results["files"]

    print("\n──────────────────────────────────────────────────────────────")
    print(f"  Analysis Report — {owner}/{repo} @ {runner.branch}")
    print("──────────────────────────────────────────────────────────────")
    print(f"  Files analysed         : {repo_stats['total_files']}")
    print(f"  Total LOC              : {repo_stats['total_loc']:,}")
    print(f"  Total Functions        : {repo_stats['total_functions']:,}")
    print(f"  Avg Function Length    : {repo_stats['avg_function_length']:.2f}")
    print(f"  Avg Cyclomatic CC      : {repo_stats['avg_cyclomatic_complexity']:.2f}")
    print(f"  Avg Maintainability    : {repo_stats['avg_maintainability_index']:.1f} / 100")
    print(f"  Duplicate code         : {repo_stats['duplicate_percentage']:.1f}%")
    print("──────────────────────────────────────────────────────────────")

    if files:
        print("\n  Top 10 most complex files (by Cyclomatic Complexity):\n")
        # Ensure we sort properly depending on features
        if "code" in features:
            top_files = sorted(files, key=lambda r: r["cyclomatic_complexity"], reverse=True)[:10]
        else:
            top_files = files[:10]
            
        for row in top_files:
            mi  = row["maintainability_index"]
            cc  = row["cyclomatic_complexity"]
            loc = row["loc"]
            cplx = row.get("estimated_complexity", "O(1)")
            space = row.get("estimated_space_complexity", "O(1)")
            rating = "🟢" if mi >= 65 else "🟡" if mi >= 40 else "🔴"
            
            output = f"  {rating} LOC={loc:5d}"
            if "code" in features:
                output += f"  CC={cc:5.1f}  MI={mi:5.1f}"
            if "complexity" in features:
                output += f"  TC={cplx:8s} SC={space:8s}"
            output += f"  {row['path']}"
            print(output)

    if "code" in features and results.get("smells"):
        print("\n  Code smells detected:")
        for smell in results["smells"]:
            print(f"    [{smell['smell_type']}] {smell['path']}:{smell['line_number']}  — {smell['detail']}")

    if "complexity" in features and results.get("inefficiencies"):
        print("\n  Algorithmic inefficiencies detected:")
        for ineff in results["inefficiencies"]:
            print(f"    [optimization] {ineff['path']} — {ineff['inefficiency']}")

    # ── Dependency Report ─────────────────────────────────────────────────────
    if "deps" in features:
        dep_report = results.get("dep_report")
        vulns      = results.get("vulnerabilities", [])
        deps       = results.get("dependencies", [])

        eco_str = ", ".join(f"{eco}: {n}" for eco, n in (dep_report.ecosystem_totals.items() if dep_report else {}.items()))
        unused_count = sum(1 for d in deps if d.get("is_unused"))
        vuln_count   = len(vulns)

        print("\n──────────────────────────────────────────────────────────────")
        print("  Dependency Report")
        print("──────────────────────────────────────────────────────────────")
        print(f"  Total packages         : {len(deps)}  ({eco_str})")
        print(f"  Vulnerable             : {vuln_count}" + (" ⚠" if vuln_count else ""))
        print(f"  Unused packages        : {unused_count}")
        if dep_report and dep_report.osv_available:
            print("  CVE data               : OSV.dev ✓")
        else:
            print("  CVE data               : offline / cached")

        if vulns:
            print()
            _SEV_ICON = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵"}
            for v in vulns:
                icon = _SEV_ICON.get(v["severity"], "⚪")
                fix = f"(fix: {v['fixed_version']})" if v.get("fixed_version") else "(no fix)"
                print(f"    {icon} [{v['severity']:8s}] {v['dep_name']} — {v['cve_id']} {fix}")
                print(f"            {v['summary'][:90]}")

        if unused_count:
            print("\n  Unused packages (declared but never imported):")
            for d in deps:
                if d.get("is_unused"):
                    print(f"    • {d['name']} ({d['ecosystem']})")

    # ── Security Report ───────────────────────────────────────────────────────
    if "security" in features:
        sec_report  = results.get("sec_report")
        sec_findings = results.get("security", [])

        total_sec = len(sec_findings)
        by_sev: dict[str, int] = {}
        for f in sec_findings:
            by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1

        sev_summary = "  ".join(
            f"{s}: {by_sev.get(s, 0)}"
            for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        )
        attack_score = sec_report.attack_surface_score if sec_report else 0
        tools_used   = ", ".join(sec_report.tools_used) if sec_report else "built-in"

        print("\n──────────────────────────────────────────────────────────────")
        print("  Security Report")
        print("──────────────────────────────────────────────────────────────")
        print(f"  Total findings         : {total_sec}")
        print(f"  Severity breakdown     : {sev_summary}")
        print(f"  Attack surface score   : {attack_score} / 100")
        print(f"  Tools used             : {tools_used}")

        if sec_findings:
            print()
            _SEV_ICON = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "INFO": "⚪"}
            for f in sec_findings:
                icon = _SEV_ICON.get(f["severity"], "⚪")
                print(f"    {icon} [{f['severity']:8s}] {f['path']}:{f['line_number']}  [{f['rule_id']}]")
                print(f"            {f['detail']}")

    print()


# ── Parser ────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="giteye",
        description="GitEye — GitHub source analysis toolkit",
    )
    sub = p.add_subparsers(dest="command", required=True)

    # ingest
    p_ingest = sub.add_parser("ingest", help="Ingest repository file tree into local DB")
    p_ingest.add_argument("repo",   metavar="owner/repo", help="Repository to ingest")
    p_ingest.add_argument("--branch", default=None, help="Target branch (defaults to repo default)")
    p_ingest.set_defaults(func=cmd_ingest)

    # fetch
    p_fetch = sub.add_parser("fetch", help="Fetch a single file's content")
    p_fetch.add_argument("repo",   metavar="owner/repo")
    p_fetch.add_argument("path",   help="File path in the repository")
    p_fetch.add_argument("--branch", default=None, help="Target branch (defaults to repo default)")
    p_fetch.set_defaults(func=cmd_fetch)

    # analyze
    pa = sub.add_parser("analyze", help="Run code-quality analysis on a repo")
    pa.add_argument("repo",   metavar="owner/repo", help="Owner/repo to analyze")
    pa.add_argument("--branch", default=None, help="Target branch (defaults to repo default)")
    pa.add_argument(
        "--fetch", action="store_true",
        help="Eagerly fetch all un-cached files before analysing",
    )
    pa.add_argument("--features", nargs="+", default=["all"], help="List of analyses to perform (e.g., code complexity)")
    pa.set_defaults(func=cmd_analyze)

    return p


def main() -> None:
    parser = build_parser()
    args   = parser.parse_args()
    
    if hasattr(args, "features"):
        if "all" in args.features:
            args.feature_list = ["code", "complexity"]
        else:
            args.feature_list = args.features
            
    args.func(args)


if __name__ == "__main__":
    main()
