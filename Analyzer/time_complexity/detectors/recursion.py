from Analyzer.time_complexity.models import NormalizedFunction

def detect_recursion(func: NormalizedFunction, all_functions: list[NormalizedFunction]) -> dict:
    """
    Detects direct and mutual recursion.
    """
    # Direct Recursion
    for call in func.calls:
        if call.target_name == func.name:
            return {"recursive": True, "type": "direct"}
            
    # Check inner loops for calls
    stack = list(func.loops)
    while stack:
        loop = stack.pop()
        for call in loop.calls:
            if call.target_name == func.name:
                return {"recursive": True, "type": "direct"}
        stack.extend(loop.inner_loops)

    # Mutual Recursion
    # Build a simple call graph
    call_graph = {}
    for f in all_functions:
        targets = set([c.target_name for c in f.calls])
        
        # also search in loops
        l_stack = list(f.loops)
        while l_stack:
            loop = l_stack.pop()
            for c in loop.calls:
                targets.add(c.target_name)
            l_stack.extend(loop.inner_loops)
            
        call_graph[f.name] = targets

    # Check if func calls someone who eventually calls func
    visited = set()
    def _dfs(current_name: str) -> bool:
        if current_name in visited:
            return False
        visited.add(current_name)
        
        if current_name in call_graph:
            for target in call_graph[current_name]:
                if target == func.name:
                    return True
                if _dfs(target):
                    return True
        return False
        
    for target in call_graph.get(func.name, []):
        if _dfs(target):
            return {"recursive": True, "type": "mutual"}

    return {"recursive": False, "type": ""}
