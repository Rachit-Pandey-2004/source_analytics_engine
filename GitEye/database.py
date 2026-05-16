"""
Thread-safe SQLite interface for GitEye file metadata.
Uses threading.local() so each thread gets its own connection.
"""
import sqlite3
import threading
from typing import Optional
from GitEye.config import DB_PATH

_local = threading.local()


def get_connection() -> sqlite3.Connection:
    """Return a per-thread SQLite connection, creating it on first access."""
    if not hasattr(_local, "conn"):
        _local.conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        _local.conn.row_factory = sqlite3.Row
        _local.conn.execute("PRAGMA journal_mode=WAL")
    return _local.conn


def init_db() -> None:
    conn = get_connection()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS files (
            repo    TEXT NOT NULL,
            branch  TEXT NOT NULL,
            path    TEXT NOT NULL,
            sha     TEXT NOT NULL,
            size    INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (repo, branch, path)
        );
    """)
    conn.commit()


def insert_file(repo: str, branch: str, path: str, sha: str, size: int) -> None:
    conn = get_connection()
    conn.execute(
        "INSERT OR REPLACE INTO files (repo, branch, path, sha, size) VALUES (?,?,?,?,?)",
        (repo, branch, path, sha, size),
    )
    conn.commit()


def get_file(repo: str, path: str, branch: str = "main") -> Optional[sqlite3.Row]:
    conn = get_connection()
    return conn.execute(
        "SELECT sha, size FROM files WHERE repo=? AND branch=? AND path=?",
        (repo, branch, path),
    ).fetchone()


def list_files(repo: str, branch: str) -> list:
    """Return all (path, sha, size) rows for a given repo+branch."""
    conn = get_connection()
    return conn.execute(
        "SELECT path, sha, size FROM files WHERE repo=? AND branch=?",
        (repo, branch),
    ).fetchall()


def repo_is_ingested(repo: str, branch: str) -> bool:
    """Return True if at least one file row exists for this repo/branch."""
    conn = get_connection()
    row = conn.execute(
        "SELECT 1 FROM files WHERE repo=? AND branch=? LIMIT 1",
        (repo, branch),
    ).fetchone()
    return row is not None