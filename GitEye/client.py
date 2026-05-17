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
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2026-03-10",
    }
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

def _list_branches(owner: str, repo: str) -> list[dict]:
    """
    Return the full branch list for a repo.
    GET /repos/{owner}/{repo}/branches
    Each item: {name, commit: {sha, url}, protected}
    """
    url = f"{GITHUB_API_BASE}/repos/{owner}/{repo}/branches"
    data = _request(url)
    return data if isinstance(data, list) else []


def _resolve_branch_sha(owner: str, repo: str, branch: Optional[str]) -> tuple[str, str]:
    """
    Resolve a branch name (or None) to (branch_name, tree_sha).

    Strategy:
      1. Fetch /repos/{owner}/{repo}/branches
      2. If `branch` is given and found → use its commit.sha
      3. Else prefer 'main', then 'master', then first branch in list

    Returns (resolved_branch_name, commit_sha)
    """
    branches = _list_branches(owner, repo)
    if not branches:
        # Fallback when API fails — use branch name as-is (old behaviour)
        name = branch or "main"
        log.warning("Branch list unavailable — using %r as tree SHA fallback", name)
        return name, name

    branch_map: dict[str, str] = {b["name"]: b["commit"]["sha"] for b in branches}

    # 1. Exact match on caller-supplied branch
    if branch and branch in branch_map:
        return branch, branch_map[branch]

    # 2. If caller supplied something not found, warn and fall through
    if branch:
        log.warning("Branch %r not found in repo — falling back to main/master", branch)

    # 3. Prefer main, then master, then first available
    for preferred in ("main", "master"):
        if preferred in branch_map:
            return preferred, branch_map[preferred]

    first = branches[0]
    log.info("Using first available branch: %r", first["name"])
    return first["name"], first["commit"]["sha"]


def get_default_branch(owner: str, repo: str) -> str:
    """
    Return the default branch name (main / master / whatever exists).
    Uses /branches endpoint — no longer relies on the repo metadata endpoint.
    """
    name, _ = _resolve_branch_sha(owner, repo, branch=None)
    return name


def get_repo_tree(owner: str, repo: str, branch: str = "main") -> Optional[dict]:
    """
    Fetch the full recursive git tree.
    Resolves branch name → commit SHA first, then calls
        GET /repos/{owner}/{repo}/git/trees/{tree_sha}?recursive=1
    """
    resolved_branch, tree_sha = _resolve_branch_sha(owner, repo, branch)
    log.debug("Tree fetch: branch=%r  sha=%s", resolved_branch, tree_sha)
    url = f"{GITHUB_API_BASE}/repos/{owner}/{repo}/git/trees/{tree_sha}?recursive=1"
    return _request(url)


def ingest_repo(owner: str, repo: str, branch: str = "main") -> dict:
    """
    Walk the repository tree and persist file metadata to SQLite.

    Resolves branch name → commit SHA via /branches, then fetches the tree
    with the correct SHA.  Metadata is stored under the resolved branch name.

    Returns {'total': int, 'ingested': int, 'skipped': int, 'branch': str}.
    """
    # Step 1: resolve branch name → commit SHA
    resolved_branch, tree_sha = _resolve_branch_sha(owner, repo, branch)
    log.info("Ingesting %s/%s @ %s (sha=%s)", owner, repo, resolved_branch, tree_sha[:8])

    # Step 2: fetch the tree using the SHA
    url = f"{GITHUB_API_BASE}/repos/{owner}/{repo}/git/trees/{tree_sha}?recursive=1"
    tree_data = _request(url)
    if tree_data is None:
        raise RuntimeError(
            f"Could not fetch tree for {owner}/{repo}@{resolved_branch} (sha={tree_sha})"
        )

    repo_key  = f"{owner}/{repo}"
    cache_key = f"{owner}/{repo}@{resolved_branch}"
    total = ingested = skipped = 0

    # Step 3: populate tree cache with ALL blobs (manifests included)
    _tree_cache[cache_key] = {
        item["path"]: item["sha"]
        for item in tree_data.get("tree", [])
        if item.get("type") == "blob"
    }
    # Also cache under the raw caller-supplied name (may differ from resolved)
    _tree_cache[f"{owner}/{repo}@{branch}"] = _tree_cache[cache_key]
    log.debug("Tree cache populated: %d entries", len(_tree_cache[cache_key]))

    # Step 4: store code file metadata in SQLite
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

        insert_file(repo_key, resolved_branch, path, sha, size)
        ingested += 1
        log.debug("Stored: %s", path)

    log.info(
        "Ingestion done — %d ingested, %d skipped of %d blobs",
        ingested, skipped, total,
    )
    return {"total": total, "ingested": ingested, "skipped": skipped, "branch": resolved_branch}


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
    Fetch the full recursive git tree for a repo/branch, return {path: sha}.
    Results are cached for the lifetime of the process.

    Correctly resolves branch name → commit SHA before calling the tree API:
        GET /repos/{owner}/{repo}/git/trees/{tree_sha}?recursive=1
    """
    cache_key = f"{owner}/{repo}@{branch}"
    if cache_key in _tree_cache:
        return _tree_cache[cache_key]

    resolved_branch, tree_sha = _resolve_branch_sha(owner, repo, branch)
    url = f"{GITHUB_API_BASE}/repos/{owner}/{repo}/git/trees/{tree_sha}?recursive=1"
    data = _request(url, silent_404=True)
    if not data:
        _tree_cache[cache_key] = {}
        return {}

    path_sha: dict[str, str] = {
        item["path"]: item["sha"]
        for item in data.get("tree", [])
        if item.get("type") == "blob"
    }

    # Cache under both the raw branch name and the resolved branch name
    _tree_cache[cache_key] = path_sha
    _tree_cache[f"{owner}/{repo}@{resolved_branch}"] = path_sha
    log.debug("Tree cached for %s (%s): %d entries", cache_key, tree_sha[:8], len(path_sha))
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