"""
Maintainability Index computation.

Formula (Microsoft variant, normalized to 0–100):
    MI_raw = 171 - 5.2*ln(HV) - 0.23*CC - 16.2*ln(LOC)
    MI     = max(0, MI_raw * 100 / 171)

Where:
    HV  = Halstead Volume  ≈ N * log2(n)
          N = total tokens (program length)
          n = unique tokens (vocabulary)
    CC  = average Cyclomatic Complexity
    LOC = logical lines of code

Interpretation:
    MI >= 65  → maintainable (green)
    20–64     → moderate concern (yellow)
    < 20      → hard to maintain (red)

Reference:
    P. Oman & J. Hagemeister, "Metrics for Assessing a Software System's
    Maintainability" (ICSM 1992).
"""
import math
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from Analyzer.code_quality.models import FileMetrics


def halstead_volume(tokens: list[str]) -> float:
    """
    Approximate Halstead Volume from a flat token list.
    HV = N * log2(n)  where N=len(tokens), n=len(unique tokens).
    """
    N = len(tokens)
    n = len(set(tokens))
    if N == 0 or n == 0:
        return 0.0
    return N * math.log2(n)


def maintainability_index(fm: "FileMetrics") -> float:
    """
    Compute and return the normalized Maintainability Index (0–100).
    Updates fm.maintainability_index in-place and also returns the value.
    """
    loc = max(fm.loc, 1)
    cc  = max(fm.cyclomatic_complexity, 1.0)
    hv  = halstead_volume(fm.tokens)

    if hv <= 0:
        hv = 1.0   # avoid ln(0)

    mi_raw = 171.0 - 5.2 * math.log(hv) - 0.23 * cc - 16.2 * math.log(loc)
    mi     = max(0.0, mi_raw * 100.0 / 171.0)
    mi     = min(mi, 100.0)   # theoretical ceiling

    fm.maintainability_index = round(mi, 2)
    return fm.maintainability_index
