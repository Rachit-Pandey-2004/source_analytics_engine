"""
Language detection — maps file extension to parser configuration.
"""
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Optional


@dataclass(frozen=True)
class LanguageConfig:
    name: str            # Human-readable language name
    parser: str          # "ast" | "tree-sitter" | "lines-only"
    ts_grammar: str      # tree-sitter grammar import path (empty if not used)
    comment_prefix: str  # single-line comment starter (for LOC counting)


_EXT_MAP: dict[str, LanguageConfig] = {
    ".py":   LanguageConfig("Python",     "ast",         "",                        "#"),
    ".js":   LanguageConfig("JavaScript", "tree-sitter", "tree_sitter_javascript",  "//"),
    ".mjs":  LanguageConfig("JavaScript", "tree-sitter", "tree_sitter_javascript",  "//"),
    ".cjs":  LanguageConfig("JavaScript", "tree-sitter", "tree_sitter_javascript",  "//"),
    ".jsx":  LanguageConfig("JavaScript", "tree-sitter", "tree_sitter_javascript",  "//"),
    ".ts":   LanguageConfig("TypeScript", "tree-sitter", "tree_sitter_typescript",  "//"),
    ".tsx":  LanguageConfig("TypeScript", "tree-sitter", "tree_sitter_typescript",  "//"),
    ".java": LanguageConfig("Java",       "tree-sitter", "tree_sitter_java",        "//"),
    ".kt":   LanguageConfig("Kotlin",     "lines-only",  "",                        "//"),
    ".go":   LanguageConfig("Go",         "tree-sitter", "tree_sitter_go",          "//"),
    ".c":    LanguageConfig("C",          "tree-sitter", "tree_sitter_c",           "//"),
    ".h":    LanguageConfig("C",          "tree-sitter", "tree_sitter_c",           "//"),
    ".cpp":  LanguageConfig("C++",        "tree-sitter", "tree_sitter_cpp",         "//"),
    ".hpp":  LanguageConfig("C++",        "tree-sitter", "tree_sitter_cpp",         "//"),
    ".cc":   LanguageConfig("C++",        "tree-sitter", "tree_sitter_cpp",         "//"),
    ".cxx":  LanguageConfig("C++",        "tree-sitter", "tree_sitter_cpp",         "//"),
    ".rs":   LanguageConfig("Rust",       "tree-sitter", "tree_sitter_rust",        "//"),
    ".rb":   LanguageConfig("Ruby",       "tree-sitter", "tree_sitter_ruby",        "#"),
    ".cs":   LanguageConfig("C#",         "lines-only",  "",                        "//"),
    ".swift":LanguageConfig("Swift",      "lines-only",  "",                        "//"),
    ".sh":   LanguageConfig("Shell",      "lines-only",  "",                        "#"),
    ".bash": LanguageConfig("Shell",      "lines-only",  "",                        "#"),
    ".md":   LanguageConfig("Markdown",   "lines-only",  "",                        ""),
}


def detect_language(path: str) -> Optional[LanguageConfig]:
    """Return the LanguageConfig for a file path, or None if unsupported."""
    suffix = PurePosixPath(path).suffix.lower()
    return _EXT_MAP.get(suffix)


def supported_extensions() -> tuple[str, ...]:
    return tuple(_EXT_MAP.keys())
