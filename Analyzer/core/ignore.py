"""
Ignore-list engine for the code analytics pipeline.

Rules applied in priority order:
  1. Directory-segment matches  (node_modules/, vendor/, …)
  2. Exact filename matches     (package-lock.json, LICENSE, …)
  3. Extension matches          (.pyc, .lock, .min.js, …)
  4. Glob patterns on filename  (*.generated.*, *_pb2.py, …)
"""
from fnmatch import fnmatch
from pathlib import PurePosixPath

# ── Directories anywhere in the path that mean "skip the whole subtree" ───────
_SKIP_DIRS: frozenset[str] = frozenset({
    "node_modules", "vendor", ".git", "__pycache__",
    ".mypy_cache", ".pytest_cache", ".tox", ".ruff_cache",
    "dist", "build", "out", "target", ".next", ".nuxt",
    ".svelte-kit", "coverage", ".nyc_output",
    "venv", ".venv", "env", ".env",
    "site-packages", "eggs", ".eggs",
    ".gradle", ".idea", ".vscode",
    "Pods", "Carthage", "DerivedData",
    ".terraform", ".serverless",
})

# ── Extensions that are always noise ─────────────────────────────────────────
_SKIP_EXTENSIONS: tuple[str, ...] = (
    # Lock / sum files
    ".lock", ".sum",
    # Bytecode
    ".pyc", ".pyo", ".class",
    # Archives & binaries
    ".jar", ".war", ".ear", ".zip", ".tar",
    ".gz", ".bz2", ".xz", ".7z", ".rar",
    ".o", ".a", ".so", ".dll", ".lib", ".exe", ".wasm",
    # Media
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".webp", ".bmp", ".ttf", ".otf", ".woff", ".woff2", ".eot",
    # Minified / source-mapped
    ".min.js", ".min.css", ".map",
    # Generated protobuf
    ".pb.go", "_pb2.py", "_pb2_grpc.py",
    # DB / certs
    ".db", ".sqlite", ".sqlite3",
    ".pem", ".crt", ".key", ".p12", ".pfx",
)

# ── Exact filenames that are always noise ─────────────────────────────────────
_SKIP_FILES: frozenset[str] = frozenset({
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "Cargo.lock", "Gemfile.lock", "poetry.lock",
    "requirements.txt", "go.sum",
    ".DS_Store", "Thumbs.db",
    "CHANGELOG.md", "CHANGELOG", "AUTHORS", "CONTRIBUTORS",
    "LICENSE", "LICENSE.md", "LICENSE.txt", "NOTICE",
})

# ── Glob patterns matched against filename ────────────────────────────────────
_SKIP_GLOBS: tuple[str, ...] = (
    "*.min.js", "*.min.css", "*.bundle.js", "*.chunk.js",
    "*-lock.*", "*.generated.*",
    "*.pb.go", "*_pb2.py", "*_pb2_grpc.py",
    "*.g.dart", "*.freezed.dart",
)

_TEST_GLOBS: tuple[str, ...] = (
    "test_*.py", "*_test.go",
    "*.spec.ts", "*.spec.js",
    "*.test.ts", "*.test.js",
)


def should_ignore(path: str, include_tests: bool = True) -> bool:
    """
    Return True if `path` (forward-slash relative to repo root)
    should be excluded from analysis.
    """
    parts    = PurePosixPath(path).parts
    filename = parts[-1] if parts else path

    # 1. Directory segment check (including "bazel-*" prefix)
    for part in parts[:-1]:
        if part in _SKIP_DIRS or part.startswith("bazel-"):
            return True

    # 2. Exact filename
    if filename in _SKIP_FILES:
        return True

    # 3. Extension (multi-part checked longest-first)
    lower = filename.lower()
    for ext in _SKIP_EXTENSIONS:
        if lower.endswith(ext):
            return True

    # 4. Glob patterns
    all_globs = _SKIP_GLOBS + (tuple() if include_tests else _TEST_GLOBS)
    for pattern in all_globs:
        if fnmatch(filename, pattern) or fnmatch(path, pattern):
            return True

    return False
