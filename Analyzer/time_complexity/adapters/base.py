from abc import ABC, abstractmethod
from tree_sitter import Node
from Analyzer.time_complexity.models import NormalizedFunction

class BaseAdapter(ABC):
    """Abstract base class for language-specific AST normalization adapters."""
    
    def __init__(self, source: bytes, root_node: Node):
        self.source = source
        self.root_node = root_node
        
    @abstractmethod
    def get_functions(self) -> list[NormalizedFunction]:
        """Extract all functions in the file into a normalized representation."""
        pass
        
    def _extract_text(self, node: Node) -> str:
        """Helper to extract raw text from a node."""
        if not node:
            return ""
        return self.source[node.start_byte:node.end_byte].decode("utf-8", errors="replace")
