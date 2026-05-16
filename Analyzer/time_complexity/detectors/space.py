import re
from Analyzer.time_complexity.models import NormalizedFunction

def analyze_space(func: NormalizedFunction) -> bool:
    """
    Simple heuristic: checks if the function body text contains
    array/list/object allocation syntax that might scale dynamically.
    """
    alloc_patterns = [
        r'\[\]', r'\{\}', r'new\s+ArrayList', r'new\s+HashMap', r'new\s+List', r'new\s+[a-zA-Z0-9_]+\[',
        r'append\(', r'push\(', r'add\('
    ]
    
    for p in alloc_patterns:
        if re.search(p, func.raw_text):
            return True
            
    return False
