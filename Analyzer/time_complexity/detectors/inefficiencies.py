from Analyzer.time_complexity.models import NormalizedFunction, NormalizedLoop

def detect_inefficiencies(func: NormalizedFunction) -> list[str]:
    """
    Detects inefficient implementation patterns inside loops.
    """
    inefficiencies = set()
    
    def _check_loop(loop: NormalizedLoop):
        text = loop.raw_text
        
        # 1. String concatenation inside loop
        if "+=" in text and ('"' in text or "'" in text or "String" in text or "str" in text):
            inefficiencies.add("string concatenation inside loop")
            
        # 2. List membership / Contains check inside loop
        if " in " in text or ".contains(" in text or ".indexOf(" in text:
            # exclude standard loop iterator `for x in arr:`
            # Simple heuristic: check if `if ` precedes the membership check
            if "if " in text and (" in " in text or ".contains" in text):
                inefficiencies.add("list membership in loop")
                
        # 3. Sorting inside loop
        if ".sort(" in text or "sorted(" in text or "Arrays.sort(" in text or "Collections.sort(" in text:
            inefficiencies.add("sorting inside loop")

        for inner in loop.inner_loops:
            _check_loop(inner)
            
    for loop in func.loops:
        _check_loop(loop)
        
    return list(inefficiencies)
