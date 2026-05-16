"""
Python analyzer — uses the stdlib `ast` module (zero extra dependencies).

Metrics computed:
  - LOC / blank / comment lines
  - Function count, average function length
  - Cyclomatic complexity (McCabe, per-function average)
  - Max nesting depth
  - Dead code (defined names never referenced in the same module)
  - Code smells: long functions, too many args, deep nesting, too many returns
  - Raw token list (for Winnowing duplicate detection)
"""
import ast
import tokenize
import io
import logging
from Analyzer.code_quality.models import BaseAnalyzer, FileMetrics, CodeSmell

log = logging.getLogger(__name__)

# Thresholds for code-smell detection
_MAX_FUNC_LINES  = 50
_MAX_ARGS        = 5
_MAX_NESTING     = 4
_MAX_RETURNS     = 5


class PythonAnalyzer(BaseAnalyzer):

    def analyze(self) -> FileMetrics:
        total, loc, blank, comment = self._count_loc("#")
        m = FileMetrics(path=self.path, language=self.language)
        m.total_lines   = total
        m.loc           = loc
        m.blank_lines   = blank
        m.comment_lines = comment
        m.tokens        = self._tokenize()

        try:
            tree = ast.parse(self.source, filename=self.path)
        except SyntaxError as exc:
            log.warning("Syntax error in %s: %s", self.path, exc)
            return m

        functions  = self._collect_functions(tree)
        m.function_count      = len(functions)
        m.avg_function_length = self._avg_func_length(functions)
        m.cyclomatic_complexity = self._avg_cyclomatic(functions)
        m.max_nesting_depth   = self._max_nesting(tree)
        m.dead_code_count     = self._dead_code(tree)
        m.code_smells         = self._code_smells(functions)
        return m

    # ── AST helpers ───────────────────────────────────────────────────────────

    def _collect_functions(self, tree: ast.AST) -> list[ast.FunctionDef]:
        return [
            node for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]

    def _func_line_count(self, node: ast.FunctionDef) -> int:
        if not node.body:
            return 0
        start = node.lineno
        end   = max(
            getattr(child, "end_lineno", node.lineno)
            for child in ast.walk(node)
        )
        return end - start + 1

    def _avg_func_length(self, functions: list) -> float:
        if not functions:
            return 0.0
        return sum(self._func_line_count(f) for f in functions) / len(functions)

    def _cyclomatic(self, node: ast.FunctionDef) -> int:
        """McCabe complexity: 1 + number of branches inside a function."""
        count = 1
        for child in ast.walk(node):
            if isinstance(child, (
                ast.If, ast.For, ast.While, ast.ExceptHandler,
                ast.With, ast.AsyncWith, ast.Assert,
            )):
                count += 1
            elif isinstance(child, ast.BoolOp):
                # each `and`/`or` adds a path
                count += len(child.values) - 1
        return count

    def _avg_cyclomatic(self, functions: list) -> float:
        if not functions:
            return 1.0
        return sum(self._cyclomatic(f) for f in functions) / len(functions)

    def _max_nesting(self, tree: ast.AST) -> int:
        """Compute maximum nesting depth of control-flow structures."""
        _NEST = (ast.If, ast.For, ast.While, ast.With,
                 ast.AsyncWith, ast.AsyncFor, ast.Try)

        def _depth(node: ast.AST, current: int) -> int:
            if isinstance(node, _NEST):
                current += 1
            return max(
                (_depth(child, current) for child in ast.iter_child_nodes(node)),
                default=current,
            )

        return _depth(tree, 0)

    def _dead_code(self, tree: ast.AST) -> int:
        """
        Count top-level defined names (functions, classes, assignments)
        that are never referenced anywhere in the module.
        This is a lightweight heuristic, not a full call-graph analysis.
        """
        defined: set[str] = set()
        referenced: set[str] = set()

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                defined.add(node.name)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        defined.add(target.id)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                referenced.add(node.id)
            elif isinstance(node, ast.Attribute):
                referenced.add(node.attr)

        return len(defined - referenced)

    def _code_smells(self, functions: list) -> list[CodeSmell]:
        smells: list[CodeSmell] = []
        for fn in functions:
            length   = self._func_line_count(fn)
            n_args   = len(fn.args.args)
            cc       = self._cyclomatic(fn)
            returns  = sum(1 for n in ast.walk(fn) if isinstance(n, ast.Return))
            nesting  = self._max_nesting(fn)

            if length > _MAX_FUNC_LINES:
                smells.append(CodeSmell(
                    "long_function", fn.lineno,
                    f"`{fn.name}` is {length} lines (>{_MAX_FUNC_LINES})",
                ))
            if n_args > _MAX_ARGS:
                smells.append(CodeSmell(
                    "too_many_args", fn.lineno,
                    f"`{fn.name}` takes {n_args} args (>{_MAX_ARGS})",
                ))
            if nesting > _MAX_NESTING:
                smells.append(CodeSmell(
                    "deep_nesting", fn.lineno,
                    f"`{fn.name}` nesting depth {nesting} (>{_MAX_NESTING})",
                ))
            if returns > _MAX_RETURNS:
                smells.append(CodeSmell(
                    "too_many_returns", fn.lineno,
                    f"`{fn.name}` has {returns} return statements (>{_MAX_RETURNS})",
                ))
            if cc > 10:
                smells.append(CodeSmell(
                    "high_complexity", fn.lineno,
                    f"`{fn.name}` cyclomatic complexity {cc} (>10)",
                ))
        return smells

    def _tokenize(self) -> list[str]:
        """Return a list of meaningful token strings (no whitespace/comments)."""
        tokens: list[str] = []
        try:
            reader = io.StringIO(self.source).readline
            for tok in tokenize.generate_tokens(reader):
                if tok.type in (
                    tokenize.COMMENT, tokenize.NEWLINE,
                    tokenize.NL, tokenize.INDENT, tokenize.DEDENT,
                    tokenize.ENCODING,
                ):
                    continue
                if tok.string.strip():
                    tokens.append(tok.string)
        except tokenize.TokenError:
            pass
        return tokens
