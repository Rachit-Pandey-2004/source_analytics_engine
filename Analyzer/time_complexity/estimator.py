from tree_sitter import Parser, Language
from typing import Optional
import importlib
import logging

from Analyzer.time_complexity.models import ComplexityResult, NormalizedFunction, NormalizedLoop
from Analyzer.time_complexity.adapters.python_adapter import PythonAdapter
from Analyzer.time_complexity.adapters.java_adapter import JavaAdapter
from Analyzer.time_complexity.adapters.javascript_adapter import JavaScriptAdapter
from Analyzer.time_complexity.detectors.loops import analyze_loops
from Analyzer.time_complexity.detectors.recursion import detect_recursion
from Analyzer.time_complexity.detectors.patterns import detect_patterns
from Analyzer.time_complexity.detectors.inefficiencies import detect_inefficiencies
from Analyzer.time_complexity.detectors.space import analyze_space
from Analyzer.time_complexity.evaluator import evaluate_complexity
from Analyzer.core.languages import LanguageConfig

log = logging.getLogger(__name__)

class ComplexityEstimator:
    """Facade for the Time Complexity Subsystem."""
    
    def __init__(self):
        self._grammar_cache = {}

    def _load_grammar(self, ts_grammar: str) -> Optional[Language]:
        if not ts_grammar:
            return None
        if ts_grammar in self._grammar_cache:
            return self._grammar_cache[ts_grammar]
        try:
            mod = importlib.import_module(ts_grammar)
            if ts_grammar == "tree_sitter_typescript":
                lang = Language(mod.language_typescript())
            else:
                lang = Language(mod.language())
            self._grammar_cache[ts_grammar] = lang
            return lang
        except Exception as exc:
            log.warning("Could not load grammar %s: %s", ts_grammar, exc)
            self._grammar_cache[ts_grammar] = None
            return None

    def analyze(self, source_bytes: bytes, lang_cfg: LanguageConfig) -> list[ComplexityResult]:
        """
        Analyzes the source code and returns a list of ComplexityResult objects (one per function).
        """
        if lang_cfg.parser != "tree-sitter" and lang_cfg.parser != "ast":
            return [] # fallback for languages we don't have structural adapters for yet

        grammar = self._load_grammar(lang_cfg.ts_grammar)
        if not grammar and lang_cfg.parser == "ast":
            # For Python, we can load tree-sitter-python
            grammar = self._load_grammar("tree_sitter_python")
            
        if not grammar:
            return []

        parser = Parser(grammar)
        tree = parser.parse(source_bytes)
        
        # Select adapter
        adapter = None
        if lang_cfg.name == "Python":
            adapter = PythonAdapter(source_bytes, tree.root_node)
        elif lang_cfg.name in ("JavaScript", "TypeScript"):
            adapter = JavaScriptAdapter(source_bytes, tree.root_node)
        elif lang_cfg.name == "Java":
            adapter = JavaAdapter(source_bytes, tree.root_node)
        else:
            # We don't have adapters for other languages yet
            return []

        functions = adapter.get_functions()
        results = []
        
        for func in functions:
            loop_data = analyze_loops(func)
            recursion_data = detect_recursion(func, functions)
            patterns = detect_patterns(func, recursion_data.get("recursive", False))
            inefficiencies = detect_inefficiencies(func)
            func.has_allocations = analyze_space(func)
            
            # Check for symbolic bounds
            has_symbolic = False
            stack = list(func.loops)
            while stack:
                l = stack.pop()
                if l.bound_type in ("symbolic", "container", "unknown"):
                    has_symbolic = True
                stack.extend(l.inner_loops)
                
            res = evaluate_complexity(
                func_name=func.name,
                loop_data=loop_data,
                recursion_data=recursion_data,
                patterns=patterns,
                inefficiencies=inefficiencies,
                has_symbolic_bounds=has_symbolic,
                has_allocations=func.has_allocations
            )
            results.append(res)
            
        return results
