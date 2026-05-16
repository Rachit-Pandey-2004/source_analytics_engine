"""
Dependency usage graph — determines which declared packages are actually imported
across the source files, and which are unused.

Also computes:
  - usage_count per dependency (number of source files that import it)
  - most-used packages (sorted by usage_count)
"""
import re
import logging
from typing import Optional

from Analyzer.dependencies.models import DependencyInfo

log = logging.getLogger(__name__)

# ── Import extractors ─────────────────────────────────────────────────────────

# Python: import X, from X import Y, import X as Y
_PY_IMPORT = re.compile(
    r"(?:from\s+([\w.]+)\s+import|import\s+([\w.,\s]+))"
)

# JS/TS: import ... from 'x', require('x')
_JS_IMPORT = re.compile(
    r"""(?:import\s+.*?from\s+['"]([^'"]+)['"]|require\s*\(\s*['"]([^'"]+)['"]\s*\))"""
)

# Go: import "x", import ( "x" )
_GO_IMPORT = re.compile(r'import\s+(?:"([^"]+)"|`([^`]+)`|\(\s*([\s\S]*?)\s*\))')
_GO_SINGLE = re.compile(r'"([^"]+)"')

# Rust: use x::y; extern crate x;
_RUST_USE = re.compile(r'(?:use\s+([\w:]+)|extern\s+crate\s+(\w+))')

# Java / Kotlin: import com.example.pkg;
_JAVA_IMPORT = re.compile(r'^\s*import\s+(?:static\s+)?([\w.]+)\s*;', re.MULTILINE)

# Ruby: require 'gem' / require_relative, gem 'name'
_RUBY_REQUIRE = re.compile(r"""(?:require|gem)\s+['"]([^'"./][^'"]*)['"]""")

# C#: using Namespace.Sub;
_CS_USING = re.compile(r'^\s*using\s+(?:static\s+)?([\w.]+)\s*;', re.MULTILINE)

# Swift: import Module
_SWIFT_IMPORT = re.compile(r'^\s*import\s+(\w+)', re.MULTILINE)

_LANG_EXTENSIONS: dict[str, str] = {
    ".py":   "python",
    ".js":   "js",
    ".mjs":  "js",
    ".cjs":  "js",
    ".ts":   "js",
    ".jsx":  "js",
    ".tsx":  "js",
    ".go":   "go",
    ".rs":   "rust",
    ".java": "java",
    ".kt":   "java",
    ".kts":  "java",
    ".rb":   "ruby",
    ".cs":   "csharp",
    ".swift":"swift",
}


def _extract_imports(path: str, source: str) -> set[str]:
    """Return a set of top-level package names imported in this file."""
    from pathlib import Path
    ext = Path(path).suffix.lower()
    lang = _LANG_EXTENSIONS.get(ext)
    names: set[str] = set()

    if lang == "python":
        for m in _PY_IMPORT.finditer(source):
            pkg = m.group(1) or m.group(2) or ""
            for part in pkg.split(","):
                top = part.strip().split(".")[0].split(" as ")[0].strip().lower()
                if top:
                    names.add(top)
    elif lang == "js":
        for m in _JS_IMPORT.finditer(source):
            pkg = (m.group(1) or m.group(2) or "").strip()
            if pkg.startswith("."):
                continue
            top = pkg if pkg.startswith("@") else pkg.split("/")[0]
            names.add(top.lower())
    elif lang == "go":
        for m in _GO_IMPORT.finditer(source):
            block = m.group(3) or ""
            for sm in _GO_SINGLE.finditer(block):
                names.add(sm.group(1).strip().lower())
            for g in (m.group(1), m.group(2)):
                if g:
                    names.add(g.strip().lower())
    elif lang == "rust":
        for m in _RUST_USE.finditer(source):
            top = (m.group(1) or m.group(2) or "").split("::")[0].lower()
            if top:
                names.add(top)
    elif lang == "java":
        for m in _JAVA_IMPORT.finditer(source):
            # com.example.lib.Class → take first two segments as package identifier
            parts = m.group(1).strip().split(".")
            # Maven artifact IDs usually match the 2nd segment (e.g. com.google.guava → guava)
            if len(parts) >= 2:
                names.add(parts[-1].lower())   # leaf class name
                names.add(parts[1].lower())     # group sub-name (e.g. "google")
    elif lang == "ruby":
        for m in _RUBY_REQUIRE.finditer(source):
            # Take gem name (first path segment, normalise dashes)
            gem = m.group(1).split("/")[0].lower().replace("-", "_")
            names.add(gem)
    elif lang == "csharp":
        for m in _CS_USING.finditer(source):
            # System.Collections → "system"
            top = m.group(1).split(".")[0].lower()
            names.add(top)
    elif lang == "swift":
        for m in _SWIFT_IMPORT.finditer(source):
            names.add(m.group(1).lower())

    return names


# ── Normalisation helpers ─────────────────────────────────────────────────────

def _normalise_dep_name(name: str) -> str:
    """Normalise package name for comparison (dashes → underscores, lowercase)."""
    return name.lower().replace("-", "_").replace(".", "_")


def _pkg_to_import_names(dep: DependencyInfo) -> set[str]:
    """
    Some packages have a different import name (e.g. Pillow → PIL).
    We include common aliases here; fall back to the normalised name.
    """
    ALIASES: dict[str, list[str]] = {
        "pillow": ["pil"],
        "beautifulsoup4": ["bs4"],
        "scikit-learn": ["sklearn"],
        "opencv-python": ["cv2"],
        "opencv-python-headless": ["cv2"],
        "python-dateutil": ["dateutil"],
        "pyyaml": ["yaml"],
        "mysqlclient": ["mysql"],
        "psycopg2-binary": ["psycopg2"],
        "python-dotenv": ["dotenv"],
        "google-cloud-storage": ["google"],
        "google-auth": ["google"],
        "azure-identity": ["azure"],
        "boto3": ["boto3", "botocore"],
    }
    norm = _normalise_dep_name(dep.name)
    alts = ALIASES.get(dep.name.lower(), ALIASES.get(norm, []))
    return {norm} | {_normalise_dep_name(a) for a in alts}


# ── Public API ────────────────────────────────────────────────────────────────

def compute_usage(
    deps: list[DependencyInfo],
    file_map: dict[str, str],
) -> None:
    """
    Compute usage_count and is_unused for each dependency.
    Mutates deps in-place.
    """
    # 1. Aggregate all imports across all source files
    all_imports: set[str] = set()
    file_imports: list[set[str]] = []
    for path, source in file_map.items():
        imported = _extract_imports(path, source)
        file_imports.append(imported)
        all_imports |= imported

    # 2. Score each dep
    pkg_variants: list[set[str]] = [_pkg_to_import_names(d) for d in deps]
    for dep, variants in zip(deps, pkg_variants):
        count = 0
        for fimports in file_imports:
            if variants & fimports:
                count += 1
        dep.usage_count = count
        # Mark unused only for non-dev packages (dev packages may not appear in src)
        if not dep.is_dev:
            dep.is_unused = count == 0
