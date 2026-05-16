"""
GitEye configuration.
All paths are resolved relative to the project root so the package
works regardless of the current working directory.
"""
import os
from pathlib import Path

# source_analytics_engine/ — grandparent of this file
PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Load .env from project root so GITHUB_TOKEN is always available
_env_file = PROJECT_ROOT / ".env"
if _env_file.exists():
    try:
        from dotenv import load_dotenv
        load_dotenv(_env_file)
    except ImportError:
        # dotenv not installed — fall back to manual parse
        for _line in _env_file.read_text().splitlines():
            _line = _line.strip()
            if _line and not _line.startswith("#") and "=" in _line:
                _k, _, _v = _line.partition("=")
                os.environ.setdefault(_k.strip(), _v.strip().strip('"').strip("'"))

DB_PATH   = str(PROJECT_ROOT / "git_eye.db")
BLOB_ROOT = str(PROJECT_ROOT / "blob_store")

GITHUB_TOKEN    = os.getenv("GITHUB_TOKEN", "")
GITHUB_API_BASE = "https://api.github.com"

MAX_FILE_SIZE    = 500_000   # 500 KB hard limit
MAX_RETRIES      = 3
RATE_LIMIT_PAUSE = 2.0       # base sleep (seconds) on 429 / network error

# Files whose extension is NOT in this tuple are skipped during ingest
ALLOWED_EXTENSIONS: tuple[str, ...] = (
    # Python
    ".py",
    # JavaScript / TypeScript
    ".js", ".mjs", ".cjs", ".jsx",
    ".ts", ".tsx",
    # Java / Kotlin
    ".java", ".kt",
    # Go
    ".go",
    # C / C++
    ".c", ".h", ".cpp", ".hpp", ".cc", ".cxx",
    # Rust
    ".rs",
    # Ruby
    ".rb",
    # C#
    ".cs",
    # Swift
    ".swift",
    # Shell
    ".sh", ".bash",
    # Markdown (docs — useful for LOC counting)
    ".md",
)