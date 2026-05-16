"""
Content-addressed blob storage.
Files stored under <BLOB_ROOT>/<sha[:2]>/<sha>  (mirrors Git loose-object layout).
"""
import os
import base64
from GitEye.config import BLOB_ROOT


def _get_blob_path(sha: str) -> str:
    prefix = sha[:2]
    dir_path = os.path.join(BLOB_ROOT, prefix)
    os.makedirs(dir_path, exist_ok=True)
    return os.path.join(dir_path, sha)


def blob_exists(sha: str) -> bool:
    return os.path.exists(_get_blob_path(sha))


def save_blob(sha: str, content_b64: str) -> None:
    """Decode base64 GitHub API response and persist raw bytes."""
    path = _get_blob_path(sha)
    # GitHub wraps base64 in newlines — strip before decoding
    content = base64.b64decode(content_b64.replace("\n", ""))
    with open(path, "wb") as f:
        f.write(content)


def load_blob(sha: str) -> bytes:
    """Return raw bytes from the blob store."""
    path = _get_blob_path(sha)
    with open(path, "rb") as f:
        return f.read()


def load_blob_text(sha: str, encoding: str = "utf-8") -> str:
    """Return blob content decoded as text (replaces undecodable bytes)."""
    return load_blob(sha).decode(encoding, errors="replace")