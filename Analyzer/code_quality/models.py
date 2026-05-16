"""
Base class and shared data structures for all language analyzers.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class CodeSmell:
    smell_type: str      # e.g. "long_function", "deep_nesting", "too_many_args"
    line_number: int
    detail: str


@dataclass
class FileMetrics:
    path: str
    language: str

    # LOC
    loc: int = 0              # total non-empty lines
    blank_lines: int = 0
    comment_lines: int = 0
    total_lines: int = 0      # raw line count including blanks

    # Functions
    function_count: int = 0
    avg_function_length: float = 0.0

    # Complexity
    cyclomatic_complexity: float = 0.0   # average per function (or per file)
    max_nesting_depth: int = 0

    # Duplication (filled in later by duplicate.py)
    duplicate_percentage: float = 0.0

    # Dead code — count of defined names never referenced
    dead_code_count: int = 0

    # Code smells
    code_smells: list[CodeSmell] = field(default_factory=list)

    # Maintainability index (0–100)
    maintainability_index: float = 0.0

    # Time Complexity Estimation
    estimated_complexity: str = "O(1)"
    estimated_space_complexity: str = "O(1)"
    complexity_confidence: float = 0.0
    complexity_reason: str = ""
    inefficiencies: list[str] = field(default_factory=list)

    # Raw tokens for Halstead / duplicate detection (not persisted)
    tokens: list[str] = field(default_factory=list)

    @property
    def code_smell_count(self) -> int:
        return len(self.code_smells)


class BaseAnalyzer(ABC):
    """Abstract base — one concrete subclass per parser backend."""

    def __init__(self, path: str, source: str, language: str):
        self.path     = path
        self.source   = source
        self.language = language
        self.lines    = source.splitlines()

    @abstractmethod
    def analyze(self) -> FileMetrics:
        """Run full analysis and return a populated FileMetrics."""

    # ── Shared helpers ────────────────────────────────────────────────────────

    def _count_loc(self, comment_prefix: str) -> tuple[int, int, int, int]:
        """Return (total, loc, blank, comment) line counts."""
        total = blank = comment = 0
        for line in self.lines:
            total += 1
            stripped = line.strip()
            if not stripped:
                blank += 1
            elif comment_prefix and stripped.startswith(comment_prefix):
                comment += 1
        loc = total - blank - comment
        return total, loc, blank, comment

    def _lines_only_metrics(self, comment_prefix: str = "") -> FileMetrics:
        """Minimal metrics for languages without a structural parser."""
        total, loc, blank, comment = self._count_loc(comment_prefix)
        m = FileMetrics(path=self.path, language=self.language)
        m.total_lines   = total
        m.loc           = loc
        m.blank_lines   = blank
        m.comment_lines = comment
        return m
