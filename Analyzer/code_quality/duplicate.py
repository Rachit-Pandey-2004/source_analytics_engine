"""
Cross-file duplicate code detection using the Winnowing algorithm.

Approach:
  1. Tokenize each file (tokens already in FileMetrics.tokens).
  2. Build k-grams of tokens and hash them.
  3. Apply a sliding window of size `w` and select the minimum hash
     in each window (Winnowing) → fingerprint set per file.
  4. For each pair of same-language files, compute Jaccard similarity
     of their fingerprint sets.
  5. Mark a file as "has duplicate code" if its max Jaccard similarity
     with any other file exceeds `threshold`.
  6. duplicate_percentage = (shared fingerprints / own fingerprints) * 100

Reference: Schleimer, Wilkerson, Aiken — "Winnowing: Local Algorithms
for Document Fingerprinting" (SIGMOD 2003).
"""
import hashlib
from collections import defaultdict
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from Analyzer.code_quality.models import FileMetrics

# Tuning parameters
_K         = 5    # k-gram size (tokens)
_W         = 4    # window size for Winnowing
_THRESHOLD = 0.15  # Jaccard similarity above which we flag duplication


def _kgrams(tokens: list[str], k: int) -> list[str]:
    return [" ".join(tokens[i: i + k]) for i in range(len(tokens) - k + 1)]


def _hash_kgram(gram: str) -> int:
    return int(hashlib.md5(gram.encode()).hexdigest(), 16) & 0xFFFFFFFF


def _winnow(tokens: list[str], k: int = _K, w: int = _W) -> frozenset[int]:
    """Return the Winnowing fingerprint set for a token list."""
    grams  = _kgrams(tokens, k)
    hashes = [_hash_kgram(g) for g in grams]
    if not hashes:
        return frozenset()

    fingerprints: set[int] = set()
    window = hashes[:w]
    fingerprints.add(min(window))

    for i in range(1, len(hashes) - w + 1):
        window = hashes[i: i + w]
        fingerprints.add(min(window))

    return frozenset(fingerprints)


def _jaccard(a: frozenset, b: frozenset) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    union = len(a | b)
    return inter / union if union else 0.0


def compute_duplicates(files: list["FileMetrics"]) -> None:
    """
    Mutates each FileMetrics.duplicate_percentage in-place.
    Groups files by language before comparison so we only compare
    same-language pairs (cross-language duplication is meaningless).
    """
    # Group by language
    by_lang: dict[str, list] = defaultdict(list)
    for fm in files:
        by_lang[fm.language].append(fm)

    for lang, group in by_lang.items():
        # Compute fingerprint for every file in this language group
        fps: list[frozenset] = []
        for fm in group:
            fps.append(_winnow(fm.tokens))

        n = len(group)
        # For each file, find max Jaccard against all others
        for i in range(n):
            if not fps[i]:
                group[i].duplicate_percentage = 0.0
                continue

            max_shared_ratio = 0.0
            total_shared     = 0
            for j in range(n):
                if i == j:
                    continue
                j_sim = _jaccard(fps[i], fps[j])
                if j_sim > max_shared_ratio:
                    max_shared_ratio = j_sim
                if fps[j]:
                    total_shared += len(fps[i] & fps[j])

            # duplicate_percentage = fraction of own fingerprints shared with others
            own = len(fps[i])
            all_shared = sum(
                len(fps[i] & fps[j]) for j in range(n) if j != i
            )
            # Clamp: a fingerprint may appear in multiple peers — cap at 100%
            dup_pct = min((all_shared / own) * 100, 100.0) if own else 0.0
            group[i].duplicate_percentage = round(dup_pct, 2)
