from Analyzer.time_complexity.models import NormalizedFunction, NormalizedLoop

def analyze_loops(func: NormalizedFunction) -> dict:
    """
    Analyzes the loops in a function to determine count and max nesting depth.
    """
    count = 0
    max_depth = 0
    
    def _traverse(loops: list[NormalizedLoop], current_depth: int):
        nonlocal count, max_depth
        for loop in loops:
            count += 1
            if current_depth > max_depth:
                max_depth = current_depth
            _traverse(loop.inner_loops, current_depth + 1)

    _traverse(func.loops, 1)
    
    return {
        "loop_count": count,
        "max_loop_depth": max_depth
    }
