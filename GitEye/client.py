"""
GitEye HTTP client — authenticated urllib3 wrapper with retry/backoff.

Public API (API-first, CLI lives in main.py):
    ingest_repo(owner, repo, branch)  -> dict  (summary stats)
    fetch_file_content(owner, repo, path, branch) -> str
"""
import time
import logging
from json import loads
from typing import Optional, Any

from urllib3 import PoolManager
from urllib3.exceptions import HTTPError

from GitEye.config import (
    GITHUB_TOKEN, GITHUB_API_BASE,
    MAX_FILE_SIZE, ALLOWED_EXTENSIONS,
    MAX_RETRIES, RATE_LIMIT_PAUSE,
)
from GitEye.database import insert_file, get_file, init_db, repo_is_ingested
from GitEye.blob import blob_exists, save_blob, load_blob_text

log = logging.getLogger(__name__)
_http = PoolManager()


# ── Internal helpers ──────────────────────────────────────────────────────────

def _auth_headers() -> dict:
    headers = {"Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28"}
    if GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    return headers


def _request(url: str, silent_404: bool = False) -> Optional[Any]:
    """Authenticated GET with exponential backoff. Returns parsed JSON or None.

    Args:
        silent_404: When True, a 404 response is logged at DEBUG level instead
                    of ERROR. Use this when probing for files that may not exist.
    """
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            resp = _http.request("GET", url, headers=_auth_headers())
        except HTTPError as exc:
            log.warning("Network error attempt %d/%d: %s", attempt, MAX_RETRIES, exc)
            time.sleep(RATE_LIMIT_PAUSE * attempt)
            continue

        if resp.status == 200:
            return loads(resp.data.decode("utf-8"))

        if resp.status in (429, 403):
            wait = int(resp.headers.get("Retry-After", RATE_LIMIT_PAUSE * attempt))
            log.warning("Rate limited — sleeping %ss (attempt %d/%d)", wait, attempt, MAX_RETRIES)
            time.sleep(wait)
            continue

        if resp.status == 404:
            if silent_404:
                log.debug("404 (expected probe miss): %s", url)
            else:
                log.error("404 Not Found: %s", url)
            return None

        log.warning("HTTP %d for %s (attempt %d/%d)", resp.status, url, attempt, MAX_RETRIES)
        time.sleep(RATE_LIMIT_PAUSE * attempt)

    log.error("All %d attempts failed for %s", MAX_RETRIES, url)
    return None


def _is_valid_file(path: str, size: int) -> bool:
    if size > MAX_FILE_SIZE:
        return False
    return path.endswith(ALLOWED_EXTENSIONS)

# ── Public API ────────────────────────────────────────────────────────────────

def get_default_branch(owner: str, repo: str) -> str:
    """Fetch the default branch for a repository."""
    url = f"{GITHUB_API_BASE}/repos/{owner}/{repo}"
    data = _request(url)
    if data and "default_branch" in data:
        return data["default_branch"]
    return "main" # fallback


def get_repo_tree(owner: str, repo: str, branch: str = "main") -> Optional[dict]:
    """Fetch the full recursive git tree from GitHub."""
    url = f"{GITHUB_API_BASE}/repos/{owner}/{repo}/git/trees/{branch}?recursive=1"
    return _request(url)


def ingest_repo(owner: str, repo: str, branch: str = "main") -> dict:
    """
    Walk the repository tree and persist file metadata to SQLite.
    Returns {'total': int, 'ingested': int, 'skipped': int}.
    """
    log.info("Ingesting %s/%s @ %s", owner, repo, branch)
    tree_data = get_repo_tree(owner, repo, branch)
    if tree_data is None:
        raise RuntimeError(f"Could not fetch tree for {owner}/{repo}@{branch}")

    repo_key = f"{owner}/{repo}"
    cache_key = f"{owner}/{repo}@{branch}"
    total = ingested = skipped = 0

    # Populate tree cache with ALL blobs so fetch_raw_file can find
    # manifest files (requirements.txt etc.) without a second API call.
    _tree_cache[cache_key] = {
        item["path"]: item["sha"]
        for item in tree_data.get("tree", [])
        if item.get("type") == "blob"
    }
    log.debug("Tree cache populated from ingest: %d entries", len(_tree_cache[cache_key]))

    for item in tree_data.get("tree", []):
        if item.get("type") != "blob":
            continue
        total += 1
        path = item["path"]
        sha  = item["sha"]
        size = item.get("size", 0)

        if not _is_valid_file(path, size):
            skipped += 1
            continue

        insert_file(repo_key, branch, path, sha, size)
        ingested += 1
        log.debug("Stored: %s", path)

    log.info(
        "Ingestion done — %d ingested, %d skipped of %d blobs",
        ingested, skipped, total,
    )
    return {"total": total, "ingested": ingested, "skipped": skipped}


def fetch_file_content(
    owner: str, repo: str, path: str, branch: str = "main"
) -> str:
    """
    Return decoded text of a file.
    Serves from blob cache when available; fetches from GitHub otherwise.
    Raises KeyError if file not in metadata (run ingest first).
    """
    repo_key = f"{owner}/{repo}"
    record = get_file(repo_key, path, branch)
    if record is None:
        raise KeyError(f"File not in metadata: {path!r} — run `ingest` first.")

    sha = record["sha"]

    if blob_exists(sha):
        log.debug("Cache hit: %s", sha)
        return load_blob_text(sha)

    log.debug("Cache miss — fetching blob %s", sha)
    blob_url = f"{GITHUB_API_BASE}/repos/{owner}/{repo}/git/blobs/{sha}"
    data = _request(blob_url)
    if data is None:
        raise RuntimeError(f"Failed to fetch blob {sha} for {path!r}")

    save_blob(sha, data["content"])
    return load_blob_text(sha)


# ── Per-session tree cache (avoids repeated tree API calls for same repo) ─────
_tree_cache: dict[str, dict[str, str]] = {}  # "{owner}/{repo}@{branch}" → {path: sha}


def _get_repo_tree(owner: str, repo: str, branch: str) -> dict[str, str]:
    """
    Fetch the full recursive git tree for a repo/branch and return a
    {path: sha} mapping.  Results are cached for the lifetime of the process.
    Uses the same URL pattern as ingest_repo:
        GET /repos/{owner}/{repo}/git/trees/{branch}?recursive=1
    """
    cache_key = f"{owner}/{repo}@{branch}"
    if cache_key in _tree_cache:
        return _tree_cache[cache_key]

    url = f"{GITHUB_API_BASE}/repos/{owner}/{repo}/git/trees/{branch}?recursive=1"
    data = _request(url, silent_404=True)
    if not data:
        _tree_cache[cache_key] = {}
        return {}

    path_sha: dict[str, str] = {}
    for item in data.get("tree", []):
        if item.get("type") == "blob":
            path_sha[item["path"]] = item["sha"]

    _tree_cache[cache_key] = path_sha
    log.debug("Tree cached for %s: %d entries", cache_key, len(path_sha))
    return path_sha


def fetch_raw_file(owner: str, repo: str, path: str, branch: str) -> Optional[str]:
    """
    Fetch a file that is not in the local metadata DB.
    Uses the same tree → sha → blob URL pattern as the rest of the engine:
        1. Look up the file SHA in the repo's git tree
        2. Fetch content via /git/blobs/{sha}  (with blob cache)
    Returns None if the file does not exist in the repo.
    """
    tree = _get_repo_tree(owner, repo, branch)
    sha = tree.get(path)
    if not sha:
        log.debug("File not in repo tree: %s", path)
        return None

    # Serve from blob cache if already fetched
    if blob_exists(sha):
        log.debug("Blob cache hit for manifest: %s (%s)", path, sha)
        return load_blob_text(sha)

    blob_url = f"{GITHUB_API_BASE}/repos/{owner}/{repo}/git/blobs/{sha}"
    data = _request(blob_url)
    if data is None:
        log.warning("Failed to fetch blob %s for manifest %s", sha, path)
        return None

    save_blob(sha, data["content"])
    return load_blob_text(sha)