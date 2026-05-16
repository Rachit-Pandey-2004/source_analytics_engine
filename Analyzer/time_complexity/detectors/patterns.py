from Analyzer.time_complexity.models import NormalizedFunction, NormalizedLoop

def detect_patterns(func: NormalizedFunction, is_recursive: bool) -> dict:
    """
    Detects algorithmic patterns like logarithmic divisions and divide-and-conquer.
    """
    patterns = {}
    
    # Logarithmic pattern (n /= 2, n >>= 1)
    has_log_division = False
    
    # Check raw text for simple division or bitshift inside loops
    stack = list(func.loops)
    while stack:
        loop = stack.pop()
        text = loop.raw_text
        if "//= 2" in text or "/= 2" in text or ">>= 1" in text or ">> 1" in text or "/ 2" in text or "// 2" in text:
            has_log_division = True
        stack.extend(loop.inner_loops)
        
    if has_log_division:
        patterns["pattern"] = "logarithmic"
        
    # Divide-and-Conquer
    if is_recursive:
        # Check if function calls itself multiple times (e.g. merge sort)
        recursive_call_count = 0
        for call in func.calls:
            if call.target_name == func.name:
                recursive_call_count += 1
                
        stack = list(func.loops)
        while stack:
            loop = stack.pop()
            for call in loop.calls:
                if call.target_name == func.name:
                    recursive_call_count += 1
            stack.extend(loop.inner_loops)
            
        if recursive_call_count > 1:
            patterns["pattern"] = "divide_and_conquer"
            patterns["recursive_calls"] = recursive_call_count
            patterns["input_reduction"] = "n/2" # Heuristic guess
            
    return patterns
