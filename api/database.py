"""
MySQL connection manager for the API gateway.

Schema:
  analysis_jobs    — job lifecycle: queued → running → completed / failed
  job_files        — per-file code metrics (FK → analysis_jobs)
  job_smells       — code smell findings (FK → analysis_jobs)
  job_inefficiencies — algorithmic inefficiencies (FK → analysis_jobs)
  job_dependencies — declared packages (FK → analysis_jobs)
  job_vulnerabilities — CVE findings (FK → analysis_jobs)
  job_security     — security pattern findings (FK → analysis_jobs)
"""
import os
import json
import logging
from contextlib import contextmanager
from pathlib import Path
from typing import Optional

import pymysql
import pymysql.cursors

log = logging.getLogger(__name__)

# ── Config (loaded from environment / .env) ────────────────────────────────────

def _getenv(key: str, default: str = "") -> str:
    # Try loading from .env manually if not already in env
    val = os.environ.get(key, "")
    if val:
        return val
    env_file = Path(__file__).resolve().parent.parent / ".env"
    if env_file.exists():
        for line in env_file.read_text().splitlines():
            line = line.strip()
            if line.startswith(key + " ") or line.startswith(key + "="):
                _, _, v = line.partition("=")
                return v.strip().strip('"').strip("'")
    return default


SQL_HOST     = _getenv("SQL_HOST",     "127.0.0.1")
SQL_PORT     = int(_getenv("SQL_PORT", "3306"))
SQL_USERNAME = _getenv("SQL_USERNAME", "root")
SQL_PASSWORD = _getenv("SQL_PASSWORD", "")
SQL_DATABASE = _getenv("SQL_DATABASE", "source_analytics")


# ── Connection factory ─────────────────────────────────────────────────────────

def _connect() -> pymysql.Connection:
    return pymysql.connect(
        host=SQL_HOST,
        port=SQL_PORT,
        user=SQL_USERNAME,
        password=SQL_PASSWORD,
        database=SQL_DATABASE,
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=False,
    )


@contextmanager
def get_db():
    """Yield a connection, commit on success, rollback on error, always close."""
    conn = _connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# ── Schema bootstrap ───────────────────────────────────────────────────────────

_DDL = """
CREATE TABLE IF NOT EXISTS analysis_jobs (
    id              VARCHAR(36)  NOT NULL PRIMARY KEY,
    repo            VARCHAR(255) NOT NULL,
    branch          VARCHAR(100) NOT NULL DEFAULT 'main',
    features        JSON         NOT NULL,
    status          ENUM('queued','running','completed','failed') NOT NULL DEFAULT 'queued',
    created_at      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    started_at      DATETIME     NULL,
    completed_at    DATETIME     NULL,
    error_message   TEXT         NULL,
    INDEX idx_jobs_repo   (repo),
    INDEX idx_jobs_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS job_summary (
    job_id              VARCHAR(36)  NOT NULL PRIMARY KEY,
    repo                VARCHAR(255) NOT NULL,
    branch              VARCHAR(100) NOT NULL,
    analysed_at         DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    total_files         INT          NOT NULL DEFAULT 0,
    total_loc           INT          NOT NULL DEFAULT 0,
    total_functions     INT          NOT NULL DEFAULT 0,
    avg_function_length FLOAT        NOT NULL DEFAULT 0,
    avg_cc              FLOAT        NOT NULL DEFAULT 0,
    avg_mi              FLOAT        NOT NULL DEFAULT 0,
    duplicate_pct       FLOAT        NOT NULL DEFAULT 0,
    total_deps          INT          NOT NULL DEFAULT 0,
    vulnerable_deps     INT          NOT NULL DEFAULT 0,
    unused_deps         INT          NOT NULL DEFAULT 0,
    security_findings   INT          NOT NULL DEFAULT 0,
    attack_surface      INT          NOT NULL DEFAULT 0,
    osv_available       TINYINT(1)   NOT NULL DEFAULT 0,
    tools_used          JSON         NULL,
    FOREIGN KEY (job_id) REFERENCES analysis_jobs(id) ON DELETE CASCADE,
    INDEX idx_summary_repo (repo)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS job_files (
    id              BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
    job_id          VARCHAR(36)  NOT NULL,
    path            VARCHAR(500) NOT NULL,
    language        VARCHAR(50)  NULL,
    loc             INT          NOT NULL DEFAULT 0,
    function_count  INT          NOT NULL DEFAULT 0,
    cyclomatic_cc   FLOAT        NOT NULL DEFAULT 0,
    maintainability FLOAT        NOT NULL DEFAULT 0,
    duplicate_pct   FLOAT        NOT NULL DEFAULT 0,
    time_complexity VARCHAR(30)  NULL,
    space_complexity VARCHAR(30) NULL,
    complexity_conf  FLOAT       NULL,
    complexity_reason TEXT       NULL,
    FOREIGN KEY (job_id) REFERENCES analysis_jobs(id) ON DELETE CASCADE,
    INDEX idx_files_job (job_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS job_smells (
    id          BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
    job_id      VARCHAR(36)  NOT NULL,
    path        VARCHAR(500) NOT NULL,
    smell_type  VARCHAR(100) NOT NULL,
    line_number INT          NULL,
    detail      TEXT         NULL,
    FOREIGN KEY (job_id) REFERENCES analysis_jobs(id) ON DELETE CASCADE,
    INDEX idx_smells_job (job_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS job_inefficiencies (
    id            BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
    job_id        VARCHAR(36)  NOT NULL,
    path          VARCHAR(500) NOT NULL,
    inefficiency  TEXT         NOT NULL,
    FOREIGN KEY (job_id) REFERENCES analysis_jobs(id) ON DELETE CASCADE,
    INDEX idx_ineff_job (job_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS job_dependencies (
    id            BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
    job_id        VARCHAR(36)  NOT NULL,
    name          VARCHAR(255) NOT NULL,
    version       VARCHAR(100) NOT NULL DEFAULT '',
    ecosystem     VARCHAR(50)  NOT NULL,
    is_dev        TINYINT(1)   NOT NULL DEFAULT 0,
    is_unused     TINYINT(1)   NOT NULL DEFAULT 0,
    usage_count   INT          NOT NULL DEFAULT 0,
    FOREIGN KEY (job_id) REFERENCES analysis_jobs(id) ON DELETE CASCADE,
    INDEX idx_deps_job (job_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS job_vulnerabilities (
    id            BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
    job_id        VARCHAR(36)  NOT NULL,
    dep_name      VARCHAR(255) NOT NULL,
    cve_id        VARCHAR(100) NOT NULL,
    severity      VARCHAR(20)  NOT NULL,
    summary       TEXT         NULL,
    fixed_version VARCHAR(100) NULL,
    FOREIGN KEY (job_id) REFERENCES analysis_jobs(id) ON DELETE CASCADE,
    INDEX idx_vulns_job  (job_id),
    INDEX idx_vulns_sev  (severity)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS job_security (
    id          BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
    job_id      VARCHAR(36)  NOT NULL,
    path        VARCHAR(500) NOT NULL,
    line_number INT          NULL,
    rule_id     VARCHAR(100) NOT NULL,
    severity    VARCHAR(20)  NOT NULL,
    detail      TEXT         NULL,
    evidence    TEXT         NULL,
    FOREIGN KEY (job_id) REFERENCES analysis_jobs(id) ON DELETE CASCADE,
    INDEX idx_sec_job (job_id),
    INDEX idx_sec_sev (severity)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
"""


def init_mysql() -> bool:
    """
    Create the database (if needed) and all tables.
    Returns True on success, False on connection failure.
    """
    try:
        # Connect without specifying database first to CREATE DATABASE if needed
        conn = pymysql.connect(
            host=SQL_HOST, port=SQL_PORT,
            user=SQL_USERNAME, password=SQL_PASSWORD,
            charset="utf8mb4",
        )
        with conn.cursor() as cur:
            cur.execute(
                f"CREATE DATABASE IF NOT EXISTS `{SQL_DATABASE}` "
                f"CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
            )
        conn.commit()
        conn.close()

        # Now connect to the database and create tables
        with get_db() as conn:
            with conn.cursor() as cur:
                for stmt in _DDL.strip().split(";\n\n"):
                    stmt = stmt.strip()
                    if stmt:
                        cur.execute(stmt)
        log.info("MySQL schema initialised — database=%s host=%s", SQL_DATABASE, SQL_HOST)
        return True
    except Exception as exc:
        log.error("MySQL init failed: %s", exc)
        return False


def check_mysql() -> bool:
    """Ping check for readiness probe."""
    try:
        with get_db() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
        return True
    except Exception:
        return False


# ── Job CRUD ───────────────────────────────────────────────────────────────────

def create_job(job_id: str, repo: str, branch: str, features: list[str]) -> None:
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO analysis_jobs (id, repo, branch, features) VALUES (%s, %s, %s, %s)",
                (job_id, repo, branch, json.dumps(features)),
            )


def set_job_running(job_id: str) -> None:
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE analysis_jobs SET status='running', started_at=NOW() WHERE id=%s",
                (job_id,),
            )


def set_job_failed(job_id: str, error: str) -> None:
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE analysis_jobs SET status='failed', completed_at=NOW(), error_message=%s WHERE id=%s",
                (error[:2000], job_id),
            )


def set_job_completed(job_id: str) -> None:
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE analysis_jobs SET status='completed', completed_at=NOW() WHERE id=%s",
                (job_id,),
            )


def get_job(job_id: str) -> Optional[dict]:
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM analysis_jobs WHERE id=%s", (job_id,))
            row = cur.fetchone()
    if row:
        row["features"] = json.loads(row["features"]) if isinstance(row["features"], str) else row["features"]
    return row


def list_jobs(repo: Optional[str] = None, limit: int = 20) -> list[dict]:
    with get_db() as conn:
        with conn.cursor() as cur:
            if repo:
                cur.execute(
                    "SELECT * FROM analysis_jobs WHERE repo=%s ORDER BY created_at DESC LIMIT %s",
                    (repo, limit),
                )
            else:
                cur.execute(
                    "SELECT * FROM analysis_jobs ORDER BY created_at DESC LIMIT %s",
                    (limit,),
                )
            rows = cur.fetchall()
    for r in rows:
        if isinstance(r.get("features"), str):
            r["features"] = json.loads(r["features"])
    return rows


def delete_job(job_id: str) -> bool:
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM analysis_jobs WHERE id=%s", (job_id,))
            return cur.rowcount > 0


# ── Result storage ─────────────────────────────────────────────────────────────

def store_results(job_id: str, repo: str, branch: str, results: dict) -> None:
    """
    Persist the full structured result from AnalyzerRunner.run() into MySQL.
    Each pillar goes into its own table.
    """
    with get_db() as conn:
        with conn.cursor() as cur:

            # ── Summary ───────────────────────────────────────────────────────
            rs = results.get("repo", {})
            dep_report = results.get("dep_report")
            sec_report = results.get("sec_report")
            deps       = results.get("dependencies", [])
            vulns      = results.get("vulnerabilities", [])
            sec_rows   = results.get("security", [])

            unused_count = sum(1 for d in deps if d.get("is_unused"))
            vuln_count   = len(vulns)
            sec_count    = len(sec_rows)
            attack_score = sec_report.attack_surface_score if sec_report else 0
            tools_used   = json.dumps(list(sec_report.tools_used)) if sec_report else "[]"
            osv_ok       = 1 if (dep_report and dep_report.osv_available) else 0

            cur.execute("""
                INSERT INTO job_summary
                  (job_id, repo, branch, total_files, total_loc, total_functions,
                   avg_function_length, avg_cc, avg_mi, duplicate_pct,
                   total_deps, vulnerable_deps, unused_deps,
                   security_findings, attack_surface, osv_available, tools_used)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                ON DUPLICATE KEY UPDATE
                  total_files=VALUES(total_files), total_loc=VALUES(total_loc),
                  security_findings=VALUES(security_findings),
                  attack_surface=VALUES(attack_surface)
            """, (
                job_id, repo, branch,
                rs.get("total_files", 0),
                rs.get("total_loc", 0),
                rs.get("total_functions", 0),
                rs.get("avg_function_length", 0.0),
                rs.get("avg_cyclomatic_complexity", 0.0),
                rs.get("avg_maintainability_index", 0.0),
                rs.get("duplicate_percentage", 0.0),
                len(deps), vuln_count, unused_count,
                sec_count, attack_score, osv_ok, tools_used,
            ))

            # ── File metrics ──────────────────────────────────────────────────
            cur.execute("DELETE FROM job_files WHERE job_id=%s", (job_id,))
            for f in results.get("files", []):
                cur.execute("""
                    INSERT INTO job_files
                      (job_id, path, language, loc, function_count,
                       cyclomatic_cc, maintainability, duplicate_pct,
                       time_complexity, space_complexity,
                       complexity_conf, complexity_reason)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                """, (
                    job_id,
                    f.get("path", ""),
                    f.get("language"),
                    f.get("loc", 0),
                    f.get("function_count", 0),
                    f.get("cyclomatic_complexity", 0.0),
                    f.get("maintainability_index", 0.0),
                    f.get("duplicate_percentage", 0.0),
                    f.get("estimated_complexity"),
                    f.get("estimated_space_complexity"),
                    f.get("complexity_confidence"),
                    f.get("complexity_reason"),
                ))

            # ── Code smells ───────────────────────────────────────────────────
            cur.execute("DELETE FROM job_smells WHERE job_id=%s", (job_id,))
            for s in results.get("smells", []):
                cur.execute(
                    "INSERT INTO job_smells (job_id, path, smell_type, line_number, detail) "
                    "VALUES (%s,%s,%s,%s,%s)",
                    (job_id, s.get("path",""), s.get("smell_type",""),
                     s.get("line_number"), s.get("detail")),
                )

            # ── Inefficiencies ────────────────────────────────────────────────
            cur.execute("DELETE FROM job_inefficiencies WHERE job_id=%s", (job_id,))
            for i in results.get("inefficiencies", []):
                cur.execute(
                    "INSERT INTO job_inefficiencies (job_id, path, inefficiency) VALUES (%s,%s,%s)",
                    (job_id, i.get("path",""), i.get("inefficiency","")),
                )

            # ── Dependencies ──────────────────────────────────────────────────
            cur.execute("DELETE FROM job_dependencies WHERE job_id=%s", (job_id,))
            for d in deps:
                cur.execute("""
                    INSERT INTO job_dependencies
                      (job_id, name, version, ecosystem, is_dev, is_unused, usage_count)
                    VALUES (%s,%s,%s,%s,%s,%s,%s)
                """, (
                    job_id,
                    d.get("name",""), d.get("version",""), d.get("ecosystem",""),
                    1 if d.get("is_dev") else 0,
                    1 if d.get("is_unused") else 0,
                    d.get("usage_count", 0),
                ))

            # ── Vulnerabilities ───────────────────────────────────────────────
            cur.execute("DELETE FROM job_vulnerabilities WHERE job_id=%s", (job_id,))
            for v in vulns:
                cur.execute("""
                    INSERT INTO job_vulnerabilities
                      (job_id, dep_name, cve_id, severity, summary, fixed_version)
                    VALUES (%s,%s,%s,%s,%s,%s)
                """, (
                    job_id,
                    v.get("dep_name",""), v.get("cve_id",""),
                    v.get("severity","UNKNOWN"),
                    (v.get("summary") or "")[:1000],
                    v.get("fixed_version"),
                ))

            # ── Security findings ─────────────────────────────────────────────
            cur.execute("DELETE FROM job_security WHERE job_id=%s", (job_id,))
            for s in sec_rows:
                cur.execute("""
                    INSERT INTO job_security
                      (job_id, path, line_number, rule_id, severity, detail, evidence)
                    VALUES (%s,%s,%s,%s,%s,%s,%s)
                """, (
                    job_id,
                    s.get("path",""), s.get("line_number"),
                    s.get("rule_id",""), s.get("severity",""),
                    (s.get("detail") or "")[:500],
                    (s.get("evidence") or "")[:500],
                ))


# ── Result retrieval ───────────────────────────────────────────────────────────

def get_result(job_id: str) -> Optional[dict]:
    """Reconstruct the full result dict from MySQL for a completed job."""
    with get_db() as conn:
        with conn.cursor() as cur:

            cur.execute("SELECT * FROM job_summary WHERE job_id=%s", (job_id,))
            summary = cur.fetchone()
            if not summary:
                return None

            cur.execute("SELECT * FROM job_files WHERE job_id=%s", (job_id,))
            files = cur.fetchall()

            cur.execute("SELECT * FROM job_smells WHERE job_id=%s", (job_id,))
            smells = cur.fetchall()

            cur.execute("SELECT * FROM job_inefficiencies WHERE job_id=%s", (job_id,))
            inefficiencies = cur.fetchall()

            cur.execute("SELECT * FROM job_dependencies WHERE job_id=%s", (job_id,))
            dependencies = cur.fetchall()

            cur.execute("SELECT * FROM job_vulnerabilities WHERE job_id=%s", (job_id,))
            vulnerabilities = cur.fetchall()

            cur.execute("SELECT * FROM job_security WHERE job_id=%s", (job_id,))
            security = cur.fetchall()

    tools = summary.get("tools_used")
    if isinstance(tools, str):
        tools = json.loads(tools)

    return {
        "job_id": job_id,
        "repo": summary["repo"],
        "branch": summary["branch"],
        "analysed_at": str(summary["analysed_at"]),
        "summary": {
            "total_files":         summary["total_files"],
            "total_loc":           summary["total_loc"],
            "total_functions":     summary["total_functions"],
            "avg_function_length": summary["avg_function_length"],
            "avg_cyclomatic_complexity": summary["avg_cc"],
            "avg_maintainability_index": summary["avg_mi"],
            "duplicate_percentage":     summary["duplicate_pct"],
        },
        "dependencies": {
            "total":       summary["total_deps"],
            "vulnerable":  summary["vulnerable_deps"],
            "unused":      summary["unused_deps"],
            "osv_available": bool(summary["osv_available"]),
            "packages":    list(dependencies),
        },
        "vulnerabilities": list(vulnerabilities),
        "security": {
            "total_findings":    summary["security_findings"],
            "attack_surface_score": summary["attack_surface"],
            "tools_used":        tools,
            "findings":          list(security),
        },
        "files":           list(files),
        "smells":          list(smells),
        "inefficiencies":  list(inefficiencies),
    }
