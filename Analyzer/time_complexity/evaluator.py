from Analyzer.time_complexity.models import ComplexityResult

def evaluate_complexity(
    func_name: str,
    loop_data: dict,
    recursion_data: dict,
    patterns: dict,
    inefficiencies: list[str],
    has_symbolic_bounds: bool,
    has_allocations: bool = False
) -> ComplexityResult:
    """
    Synthesizes the extracted patterns and normalizations into a final estimate.
    """
    res = ComplexityResult()
    res.loop_count = loop_data.get("loop_count", 0)
    res.max_loop_depth = loop_data.get("max_loop_depth", 0)
    res.recursive = recursion_data.get("recursive", False)
    res.recursion_type = recursion_data.get("type", "")
    res.inefficiencies = inefficiencies
    
    reasons = []
    confidence = 0.90 # base confidence
    
    # --- Time Complexity (Existing Logic) ---
    if patterns.get("pattern") == "divide_and_conquer":
        res.estimated_complexity = "O(n log n)"
        reasons.append("Detected divide and conquer recursive pattern")
        res.algorithm = "divide_and_conquer"
        confidence = 0.85
    elif patterns.get("pattern") == "logarithmic":
        if res.max_loop_depth == 1:
            res.estimated_complexity = "O(log n)"
            reasons.append("Detected logarithmic division inside loop")
            res.algorithm = "binary_search_like"
        elif res.max_loop_depth > 1:
            res.estimated_complexity = f"O(n^{res.max_loop_depth-1} log n)"
            reasons.append("Detected logarithmic division within nested loops")
            confidence = 0.80
    elif res.recursive:
        res.estimated_complexity = "O(n) or O(2^n)"
        reasons.append(f"Detected {res.recursion_type} recursion")
        confidence = 0.60
    else:
        if res.max_loop_depth == 0:
            res.estimated_complexity = "O(1)"
            reasons.append("No loops or recursion detected")
        elif res.max_loop_depth == 1:
            if has_symbolic_bounds:
                res.estimated_complexity = "O(n)"
                reasons.append("Single loop with symbolic/container bounds")
            else:
                res.estimated_complexity = "O(1)"
                reasons.append("Single loop with constant bounds")
                confidence = 0.80
        elif res.max_loop_depth == 2:
            if has_symbolic_bounds:
                res.estimated_complexity = "O(n²)"
                reasons.append("2 nested loops over symbolic/container bounds")
            else:
                res.estimated_complexity = "O(1)"
                reasons.append("Nested loops but bounds appear constant")
                confidence = 0.70
        else:
            res.estimated_complexity = f"O(n^{res.max_loop_depth})"
            reasons.append(f"{res.max_loop_depth} nested loops detected")

    # --- Space Complexity Heuristics ---
    if res.recursive:
        if patterns.get("pattern") == "divide_and_conquer":
            res.estimated_space_complexity = "O(log n)"
            reasons.append("Space complexity limited by logarithmic recursion stack")
        else:
            res.estimated_space_complexity = "O(n)"
            reasons.append("Space complexity scales with recursion depth")
    elif has_allocations:
        if res.max_loop_depth >= 1 and has_symbolic_bounds:
            res.estimated_space_complexity = f"O(n)"
            reasons.append("Detected data structure allocation inside symbolic loop")
        else:
            res.estimated_space_complexity = "O(k) ~ O(1)"
            reasons.append("Static or constant size allocation detected")
    else:
        res.estimated_space_complexity = "O(1)"
        reasons.append("In-place operations with no significant allocations")

    res.confidence = round(confidence, 2)
    res.reason = reasons
    return res
