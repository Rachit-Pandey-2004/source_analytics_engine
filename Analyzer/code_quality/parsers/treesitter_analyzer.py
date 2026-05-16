"""
Tree-sitter analyzer — handles JS, TS, Java, Go, C/C++, Rust, Ruby.

Uses tree-sitter 0.23+ API where grammars are installed as separate
PyPI packages (e.g. tree-sitter-javascript) and loaded via:
    import tree_sitter_javascript as ts_js
    Language(ts_js.language())

Metrics computed per language (mirrors PythonAnalyzer output):
  - LOC / blank / comment lines
  - Function count, average function length
  - Cyclomatic complexity (branch-count heuristic via node type queries)
  - Max nesting depth
  - Dead code count (definition vs usage, approximated)
  - Code smells
  - Raw token list for Winnowing
"""
import logging
import importlib
from typing import Optional

from tree_sitter import Language, Parser, Node

from Analyzer.code_quality.models import BaseAnalyzer, FileMetrics, CodeSmell
from Analyzer.core.languages import LanguageConfig

log = logging.getLogger(__name__)

# ── Branch node types per language (for cyclomatic complexity) ────────────────
_BRANCH_TYPES: dict[str, frozenset[str]] = {
    "JavaScript": frozenset({
        "if_statement", "else_clause", "for_statement", "for_in_statement",
        "while_statement", "do_statement", "switch_case", "catch_clause",
        "ternary_expression", "logical_expression",
    }),
    "TypeScript": frozenset({
        "if_statement", "else_clause", "for_statement", "for_in_statement",
        "while_statement", "do_statement", "switch_case", "catch_clause",
        "ternary_expression", "logical_expression",
    }),
    "Java": frozenset({
        "if_statement", "else", "for_statement", "enhanced_for_statement",
        "while_statement", "do_statement", "switch_label", "catch_clause",
        "ternary_expression",
    }),
    "Go": frozenset({
        "if_statement", "else_clause", "for_statement", "range_clause",
        "switch_statement", "type_switch_statement", "case_clause",
        "communication_case",
    }),
    "C": frozenset({
        "if_statement", "else_clause", "for_statement", "while_statement",
        "do_statement", "switch_statement", "case_statement",
        "conditional_expression",
    }),
    "C++": frozenset({
        "if_statement", "else_clause", "for_statement", "while_statement",
        "do_statement", "switch_statement", "case_statement",
        "conditional_expression", "try_statement", "catch_clause",
    }),
    "Rust": frozenset({
        "if_expression", "else_clause", "for_expression", "while_expression",
        "loop_expression", "match_arm", "if_let_expression",
        "while_let_expression",
    }),
    "Ruby": frozenset({
        "if", "unless", "elsif", "else", "while", "until", "for",
        "case", "when", "rescue", "conditional",
    }),
}

# ── Function node types per language ─────────────────────────────────────────
_FUNC_TYPES: dict[str, frozenset[str]] = {
    "JavaScript": frozenset({"function_declaration", "function_expression",
                              "arrow_function", "method_definition"}),
    "TypeScript": frozenset({"function_declaration", "function_expression",
                              "arrow_function", "method_definition",
                              "method_signature"}),
    "Java":       frozenset({"method_declaration", "constructor_declaration"}),
    "Go":         frozenset({"function_declaration", "method_declaration",
                              "func_literal"}),
    "C":          frozenset({"function_definition"}),
    "C++":        frozenset({"function_definition"}),
    "Rust":       frozenset({"function_item", "closure_expression"}),
    "Ruby":       frozenset({"method", "singleton_method", "lambda"}),
}

# ── Nesting node types (scopes that deepen nesting) ───────────────────────────
_NESTING_TYPES: dict[str, frozenset[str]] = {
    "JavaScript": frozenset({"if_statement", "for_statement", "while_statement",
                              "do_statement", "switch_statement"}),
    "TypeScript": frozenset({"if_statement", "for_statement", "while_statement",
                              "do_statement", "switch_statement"}),
    "Java":       frozenset({"if_statement", "for_statement", "while_statement",
                              "do_statement", "switch_statement"}),
    "Go":         frozenset({"if_statement", "for_statement", "switch_statement"}),
    "C":          frozenset({"if_statement", "for_statement", "while_statement",
                              "do_statement", "switch_statement"}),
    "C++":        frozenset({"if_statement", "for_statement", "while_statement",
                              "do_statement", "switch_statement", "try_statement"}),
    "Rust":       frozenset({"if_expression", "for_expression", "while_expression",
                              "loop_expression", "match_expression"}),
    "Ruby":       frozenset({"if", "while", "for", "until", "case"}),
}


# ── Grammar cache (import + Language object) ──────────────────────────────────
_grammar_cache: dict[str, Optional[Language]] = {}


def _load_grammar(ts_grammar: str) -> Optional[Language]:
    if ts_grammar in _grammar_cache:
        return _grammar_cache[ts_grammar]
    try:
        mod = importlib.import_module(ts_grammar)
        # tree-sitter-typescript exposes .language_typescript / .language_tsx
        if ts_grammar == "tree_sitter_typescript":
            lang = Language(mod.language_typescript())
        else:
            lang = Language(mod.language())
        _grammar_cache[ts_grammar] = lang
        return lang
    except Exception as exc:
        log.warning("Could not load grammar %s: %s", ts_grammar, exc)
        _grammar_cache[ts_grammar] = None
        return None


class TreeSitterAnalyzer(BaseAnalyzer):

    def __init__(self, path: str, source: str, language: str,
                 lang_cfg: LanguageConfig):
        super().__init__(path, source, language)
        self._lang_cfg = lang_cfg

    def analyze(self) -> FileMetrics:
        total, loc, blank, comment = self._count_loc(self._lang_cfg.comment_prefix)
        m = FileMetrics(path=self.path, language=self.language)
        m.total_lines   = total
        m.loc           = loc
        m.blank_lines   = blank
        m.comment_lines = comment

        grammar = _load_grammar(self._lang_cfg.ts_grammar)
        if grammar is None:
            log.warning("Falling back to lines-only for %s", self.path)
            return m

        parser = Parser(grammar)
        src_bytes = self.source.encode("utf-8", errors="replace")
        tree = parser.parse(src_bytes)
        root = tree.root_node

        m.tokens = self._extract_tokens(root, src_bytes)

        func_nodes = self._collect(root, _FUNC_TYPES.get(self.language, frozenset()))
        m.function_count        = len(func_nodes)
        m.avg_function_length   = self._avg_func_length(func_nodes)
        m.cyclomatic_complexity = self._avg_cyclomatic(root, func_nodes)
        m.max_nesting_depth     = self._max_nesting(root)
        m.dead_code_count       = 0   # cross-file dead code not practical via TS alone
        m.code_smells           = self._code_smells(func_nodes, src_bytes)
        return m

    # ── Tree traversal helpers ────────────────────────────────────────────────

    def _collect(self, root: Node, type_set: frozenset) -> list[Node]:
        results: list[Node] = []
        stack = [root]
        while stack:
            node = stack.pop()
            if node.type in type_set:
                results.append(node)
            stack.extend(node.children)
        return results

    def _avg_func_length(self, func_nodes: list[Node]) -> float:
        if not func_nodes:
            return 0.0
        lengths = [n.end_point[0] - n.start_point[0] + 1 for n in func_nodes]
        return sum(lengths) / len(lengths)

    def _cyclomatic_for_func(self, func_node: Node) -> int:
        branch_types = _BRANCH_TYPES.get(self.language, frozenset())
        count = 1
        stack = list(func_node.children)
        while stack:
            node = stack.pop()
            if node.type in branch_types:
                count += 1
            stack.extend(node.children)
        return count

    def _avg_cyclomatic(self, root: Node, func_nodes: list[Node]) -> float:
        if not func_nodes:
            # file-level branch count
            branch_types = _BRANCH_TYPES.get(self.language, frozenset())
            count = sum(
                1 for n in self._collect(root, branch_types)
            )
            return float(count + 1)
        return sum(self._cyclomatic_for_func(f) for f in func_nodes) / len(func_nodes)

    def _nesting_depth(self, node: Node, nesting_types: frozenset, depth: int = 0) -> int:
        if node.type in nesting_types:
            depth += 1
        return max(
            (self._nesting_depth(child, nesting_types, depth) for child in node.children),
            default=depth,
        )

    def _max_nesting(self, root: Node) -> int:
        nt = _NESTING_TYPES.get(self.language, frozenset())
        return self._nesting_depth(root, nt)

    def _extract_tokens(self, root: Node, src: bytes) -> list[str]:
        """Leaf node text tokens (no whitespace nodes)."""
        tokens: list[str] = []
        stack = [root]
        while stack:
            node = stack.pop()
            if not node.children:  # leaf
                text = src[node.start_byte:node.end_byte].decode("utf-8", errors="replace")
                if text.strip():
                    tokens.append(text.strip())
            else:
                stack.extend(node.children)
        return tokens

    def _code_smells(self, func_nodes: list[Node], src: bytes) -> list[CodeSmell]:
        smells: list[CodeSmell] = []
        for fn in func_nodes:
            length = fn.end_point[0] - fn.start_point[0] + 1
            cc     = self._cyclomatic_for_func(fn)
            line   = fn.start_point[0] + 1
            name   = self._func_name(fn, src)

            if length > 50:
                smells.append(CodeSmell(
                    "long_function", line,
                    f"`{name}` is {length} lines (>50)",
                ))
            if cc > 10:
                smells.append(CodeSmell(
                    "high_complexity", line,
                    f"`{name}` cyclomatic complexity {cc} (>10)",
                ))
        return smells

    def _func_name(self, fn: Node, src: bytes) -> str:
        for child in fn.children:
            if child.type in ("identifier", "property_identifier"):
                return src[child.start_byte:child.end_byte].decode("utf-8", errors="replace")
        return "<anonymous>"
