"""
Analyzer metrics persistence — new SQLite tables in git_eye.db.

Tables:
  file_metrics   — one row per (repo, branch, path) analysis run
  repo_metrics   — rolled-up per (repo, branch)
  code_smells    — detail rows for every smell found
"""
import sqlite3
import threading
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from GitEye.config import DB_PATH

if TYPE_CHECKING:
    from Analyzer.code_quality.models import FileMetrics, CodeSmell

_local = threading.local()


def _conn() -> sqlite3.Connection:
    if not hasattr(_local, "conn"):
        _local.conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        _local.conn.row_factory = sqlite3.Row
        _local.conn.execute("PRAGMA journal_mode=WAL")
    return _local.conn


def init_metrics_db() -> None:
    conn = _conn()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS file_metrics (
            id                      INTEGER PRIMARY KEY AUTOINCREMENT,
            repo                    TEXT NOT NULL,
            branch                  TEXT NOT NULL,
            path                    TEXT NOT NULL,
            language                TEXT NOT NULL,
            analyzed_at             TEXT NOT NULL,
            loc                     INTEGER,
            blank_lines             INTEGER,
            comment_lines           INTEGER,
            total_lines             INTEGER,
            function_count          INTEGER,
            avg_function_length     REAL,
            cyclomatic_complexity   REAL,
            max_nesting_depth       INTEGER,
            duplicate_percentage    REAL,
            dead_code_count         INTEGER,
            code_smell_count        INTEGER,
            maintainability_index   REAL,
            UNIQUE(repo, branch, path)
        );

        CREATE TABLE IF NOT EXISTS repo_metrics (
            id                          INTEGER PRIMARY KEY AUTOINCREMENT,
            repo                        TEXT NOT NULL,
            branch                      TEXT NOT NULL,
            analyzed_at                 TEXT NOT NULL,
            total_files                 INTEGER,
            total_loc                   INTEGER,
            avg_cyclomatic_complexity   REAL,
            avg_maintainability_index   REAL,
            duplicate_percentage        REAL,
            UNIQUE(repo, branch)
        );

        CREATE TABLE IF NOT EXISTS code_smells (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            repo        TEXT NOT NULL,
            branch      TEXT NOT NULL,
            path        TEXT NOT NULL,
            smell_type  TEXT NOT NULL,
            line_number INTEGER,
            detail      TEXT
        );

        CREATE TABLE IF NOT EXISTS inefficiencies (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            repo        TEXT NOT NULL,
            branch      TEXT NOT NULL,
            path        TEXT NOT NULL,
            inefficiency TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS dependencies (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            repo            TEXT NOT NULL,
            branch          TEXT NOT NULL,
            name            TEXT NOT NULL,
            version         TEXT,
            ecosystem       TEXT NOT NULL,
            is_dev          INTEGER DEFAULT 0,
            usage_count     INTEGER DEFAULT 0,
            is_unused       INTEGER DEFAULT 0,
            UNIQUE(repo, branch, ecosystem, name)
        );

        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            repo            TEXT NOT NULL,
            branch          TEXT NOT NULL,
            dep_name        TEXT NOT NULL,
            ecosystem       TEXT NOT NULL,
            cve_id          TEXT NOT NULL,
            severity        TEXT NOT NULL,
            summary         TEXT,
            fixed_version   TEXT
        );

        CREATE TABLE IF NOT EXISTS security_findings (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            repo        TEXT NOT NULL,
            branch      TEXT NOT NULL,
            path        TEXT NOT NULL,
            line_number INTEGER,
            rule_id     TEXT NOT NULL,
            severity    TEXT NOT NULL,
            detail      TEXT,
            evidence    TEXT,
            source      TEXT DEFAULT 'python'
        );
    """)
    
    # Add new columns for complexity subsystem
    for col, col_type in [("estimated_complexity", "TEXT DEFAULT 'O(1)'"), 
                          ("estimated_space_complexity", "TEXT DEFAULT 'O(1)'"), 
                          ("complexity_confidence", "REAL DEFAULT 0.0"), 
                          ("complexity_reason", "TEXT")]:
        try:
            conn.execute(f"ALTER TABLE file_metrics ADD COLUMN {col} {col_type}")
        except sqlite3.OperationalError:
            pass
            
    conn.commit()


def upsert_file_metrics(repo: str, branch: str, fm: "FileMetrics") -> None:
    conn  = _conn()
    now   = datetime.now(timezone.utc).isoformat()
    conn.execute("""
        INSERT INTO file_metrics (
            repo, branch, path, language, analyzed_at,
            loc, blank_lines, comment_lines, total_lines,
            function_count, avg_function_length,
            cyclomatic_complexity, max_nesting_depth,
            duplicate_percentage, dead_code_count,
            code_smell_count, maintainability_index,
            estimated_complexity, estimated_space_complexity,
            complexity_confidence, complexity_reason
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(repo, branch, path) DO UPDATE SET
            language              = excluded.language,
            analyzed_at           = excluded.analyzed_at,
            loc                   = excluded.loc,
            blank_lines           = excluded.blank_lines,
            comment_lines         = excluded.comment_lines,
            total_lines           = excluded.total_lines,
            function_count        = excluded.function_count,
            avg_function_length   = excluded.avg_function_length,
            cyclomatic_complexity = excluded.cyclomatic_complexity,
            max_nesting_depth     = excluded.max_nesting_depth,
            duplicate_percentage  = excluded.duplicate_percentage,
            dead_code_count       = excluded.dead_code_count,
            code_smell_count      = excluded.code_smell_count,
            maintainability_index = excluded.maintainability_index,
            estimated_complexity  = excluded.estimated_complexity,
            estimated_space_complexity = excluded.estimated_space_complexity,
            complexity_confidence = excluded.complexity_confidence,
            complexity_reason     = excluded.complexity_reason
    """, (
        repo, branch, fm.path, fm.language, now,
        fm.loc, fm.blank_lines, fm.comment_lines, fm.total_lines,
        fm.function_count, fm.avg_function_length,
        fm.cyclomatic_complexity, fm.max_nesting_depth,
        fm.duplicate_percentage, fm.dead_code_count,
        fm.code_smell_count, fm.maintainability_index,
        fm.estimated_complexity, fm.estimated_space_complexity,
        fm.complexity_confidence, fm.complexity_reason
    ))
    conn.commit()


def upsert_inefficiencies(repo: str, branch: str, fm: "FileMetrics") -> None:
    conn = _conn()
    conn.execute(
        "DELETE FROM inefficiencies WHERE repo=? AND branch=? AND path=?",
        (repo, branch, fm.path),
    )
    conn.executemany(
        "INSERT INTO inefficiencies (repo,branch,path,inefficiency) VALUES (?,?,?,?)",
        [(repo, branch, fm.path, i) for i in fm.inefficiencies],
    )
    conn.commit()

def upsert_code_smells(repo: str, branch: str, fm: "FileMetrics") -> None:
    conn = _conn()
    # Clear old smells for this file before re-inserting
    conn.execute(
        "DELETE FROM code_smells WHERE repo=? AND branch=? AND path=?",
        (repo, branch, fm.path),
    )
    conn.executemany(
        "INSERT INTO code_smells (repo,branch,path,smell_type,line_number,detail) VALUES (?,?,?,?,?,?)",
        [(repo, branch, fm.path, s.smell_type, s.line_number, s.detail)
         for s in fm.code_smells],
    )
    conn.commit()


def upsert_repo_metrics(
    repo: str, branch: str,
    total_files: int, total_loc: int,
    avg_cc: float, avg_mi: float, dup_pct: float,
) -> None:
    conn = _conn()
    now  = datetime.now(timezone.utc).isoformat()
    conn.execute("""
        INSERT INTO repo_metrics (
            repo, branch, analyzed_at,
            total_files, total_loc,
            avg_cyclomatic_complexity, avg_maintainability_index,
            duplicate_percentage
        ) VALUES (?,?,?,?,?,?,?,?)
        ON CONFLICT(repo, branch) DO UPDATE SET
            analyzed_at                 = excluded.analyzed_at,
            total_files                 = excluded.total_files,
            total_loc                   = excluded.total_loc,
            avg_cyclomatic_complexity   = excluded.avg_cyclomatic_complexity,
            avg_maintainability_index   = excluded.avg_maintainability_index,
            duplicate_percentage        = excluded.duplicate_percentage
    """, (repo, branch, now, total_files, total_loc, avg_cc, avg_mi, dup_pct))
    conn.commit()


def get_file_metrics(repo: str, branch: str) -> list:
    conn = _conn()
    return conn.execute(
        "SELECT * FROM file_metrics WHERE repo=? AND branch=? ORDER BY cyclomatic_complexity DESC",
        (repo, branch),
    ).fetchall()


def get_code_smells(repo: str, branch: str) -> list:
    conn = _conn()
    return conn.execute(
        "SELECT * FROM code_smells WHERE repo=? AND branch=? ORDER BY smell_type, path",
        (repo, branch),
    ).fetchall()

def get_inefficiencies(repo: str, branch: str) -> list:
    conn = _conn()
    return conn.execute(
        "SELECT * FROM inefficiencies WHERE repo=? AND branch=? ORDER BY path",
        (repo, branch),
    ).fetchall()


# ── Dependency & Vulnerability persistence ────────────────────────────────────

def upsert_dependencies(repo: str, branch: str, deps: list) -> None:
    """Persist a list of DependencyInfo objects. Also saves their vulnerabilities."""
    from Analyzer.dependencies.models import DependencyInfo
    conn = _conn()
    # Clear previous run for this repo/branch
    conn.execute("DELETE FROM dependencies WHERE repo=? AND branch=?", (repo, branch))
    conn.execute("DELETE FROM vulnerabilities WHERE repo=? AND branch=?", (repo, branch))
    for dep in deps:
        conn.execute("""
            INSERT OR REPLACE INTO dependencies
              (repo, branch, name, version, ecosystem, is_dev, usage_count, is_unused)
            VALUES (?,?,?,?,?,?,?,?)
        """, (repo, branch, dep.name, dep.version, dep.ecosystem,
              int(dep.is_dev), dep.usage_count, int(dep.is_unused)))
        for vuln in dep.vulnerabilities:
            conn.execute("""
                INSERT INTO vulnerabilities
                  (repo, branch, dep_name, ecosystem, cve_id, severity, summary, fixed_version)
                VALUES (?,?,?,?,?,?,?,?)
            """, (repo, branch, dep.name, dep.ecosystem,
                  vuln.cve_id, vuln.severity, vuln.summary, vuln.fixed_version))
    conn.commit()


def get_dependencies(repo: str, branch: str) -> list:
    conn = _conn()
    return conn.execute(
        "SELECT * FROM dependencies WHERE repo=? AND branch=? ORDER BY usage_count DESC",
        (repo, branch),
    ).fetchall()


def get_vulnerabilities(repo: str, branch: str) -> list:
    conn = _conn()
    return conn.execute(
        """SELECT * FROM vulnerabilities WHERE repo=? AND branch=?
           ORDER BY CASE severity
             WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1
             WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END""",
        (repo, branch),
    ).fetchall()


# ── Security findings persistence ─────────────────────────────────────────────

def upsert_security_findings(repo: str, branch: str, findings: list) -> None:
    conn = _conn()
    conn.execute("DELETE FROM security_findings WHERE repo=? AND branch=?", (repo, branch))
    conn.executemany("""
        INSERT INTO security_findings
          (repo, branch, path, line_number, rule_id, severity, detail, evidence, source)
        VALUES (?,?,?,?,?,?,?,?,?)
    """, [
        (repo, branch, f.path, f.line_number, f.rule_id,
         f.severity, f.detail, f.evidence, f.source)
        for f in findings
    ])
    conn.commit()


def get_security_findings(repo: str, branch: str) -> list:
    conn = _conn()
    return conn.execute(
        """SELECT * FROM security_findings WHERE repo=? AND branch=?
           ORDER BY CASE severity
             WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1
             WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END,
           path, line_number""",
        (repo, branch),
    ).fetchall()
