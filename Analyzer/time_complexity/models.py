from dataclasses import dataclass, field
from typing import Optional, Any

@dataclass
class ComplexityResult:
    """The final output model required by the Time Complexity Subsystem."""
    loop_count: int = 0
    max_loop_depth: int = 0
    recursive: bool = False
    recursion_type: str = "" # "direct", "mutual", or ""
    estimated_complexity: str = "O(1)"
    estimated_space_complexity: str = "O(1)"
    confidence: float = 0.0
    algorithm: str = "unknown"
    inefficiencies: list[str] = field(default_factory=list)
    reason: list[str] = field(default_factory=list)

@dataclass
class NormalizedCall:
    """A generic function call representation."""
    target_name: str
    line_number: int
    arguments: list[str] = field(default_factory=list)

@dataclass
class NormalizedLoop:
    """A generic loop representation."""
    loop_type: str # "for", "while", "foreach"
    line_number: int
    bound_type: str = "unknown" # "constant", "symbolic", "container"
    variables: list[str] = field(default_factory=list)
    inner_loops: list["NormalizedLoop"] = field(default_factory=list)
    calls: list[NormalizedCall] = field(default_factory=list)
    raw_text: str = "" # useful for inefficiency checks

@dataclass
class NormalizedFunction:
    """A generic function representation."""
    name: str
    line_number: int
    loops: list[NormalizedLoop] = field(default_factory=list)
    calls: list[NormalizedCall] = field(default_factory=list)
    raw_text: str = ""
    has_allocations: bool = False
