from tree_sitter import Node
from Analyzer.time_complexity.models import NormalizedFunction, NormalizedLoop, NormalizedCall
from Analyzer.time_complexity.adapters.base import BaseAdapter

class PythonAdapter(BaseAdapter):
    
    def get_functions(self) -> list[NormalizedFunction]:
        functions = []
        for node in self._find_nodes(self.root_node, "function_definition"):
            func = self._parse_function(node)
            if func:
                functions.append(func)
        return functions
        
    def _find_nodes(self, node: Node, node_type: str) -> list[Node]:
        results = []
        stack = [node]
        while stack:
            n = stack.pop()
            if n.type == node_type:
                results.append(n)
            stack.extend(n.children)
        return results

    def _parse_function(self, func_node: Node) -> NormalizedFunction:
        name_node = func_node.child_by_field_name("name")
        name = self._extract_text(name_node) if name_node else "unknown"
        
        body_node = func_node.child_by_field_name("body")
        if not body_node:
            return None
            
        nf = NormalizedFunction(
            name=name,
            line_number=func_node.start_point[0] + 1,
            raw_text=self._extract_text(func_node)
        )
        
        # Traverse body
        self._traverse_body(body_node, nf.loops, nf.calls)
        return nf
        
    def _traverse_body(self, node: Node, loops_list: list, calls_list: list):
        """Recursively collect loops and calls, maintaining nesting for loops."""
        for child in node.children:
            if child.type in ("for_statement", "while_statement"):
                nl = self._parse_loop(child)
                loops_list.append(nl)
            elif child.type == "call":
                nc = self._parse_call(child)
                if nc:
                    calls_list.append(nc)
                # Calls can also have nested expressions, but we only care about the top-level call here
                self._traverse_body(child, loops_list, calls_list)
            else:
                self._traverse_body(child, loops_list, calls_list)
                
    def _parse_loop(self, loop_node: Node) -> NormalizedLoop:
        nl = NormalizedLoop(
            loop_type="for" if loop_node.type == "for_statement" else "while",
            line_number=loop_node.start_point[0] + 1,
            raw_text=self._extract_text(loop_node)
        )
        
        # Heuristics for bound type
        if loop_node.type == "for_statement":
            right = loop_node.child_by_field_name("right")
            if right:
                text = self._extract_text(right).strip()
                if text.startswith("range("):
                    # Check if contains len() or variables
                    if "len(" in text:
                        nl.bound_type = "container"
                    elif any(c.isalpha() for c in text.replace("range(", "").replace(")", "")):
                        nl.bound_type = "symbolic"
                    else:
                        nl.bound_type = "constant"
                else:
                    nl.bound_type = "container" # iterating over a list/dict directly
        elif loop_node.type == "while_statement":
            cond = loop_node.child_by_field_name("condition")
            if cond:
                text = self._extract_text(cond).strip()
                if "<" in text or ">" in text or "!=" in text:
                    # Simplistic check: if rhs is number
                    parts = text.split("<") if "<" in text else text.split(">")
                    if len(parts) == 2 and parts[1].strip().isdigit():
                        nl.bound_type = "constant"
                    else:
                        nl.bound_type = "symbolic"
        
        body = loop_node.child_by_field_name("body")
        if body:
            self._traverse_body(body, nl.inner_loops, nl.calls)
            
        return nl
        
    def _parse_call(self, call_node: Node) -> NormalizedCall:
        func = call_node.child_by_field_name("function")
        if not func:
            return None
        name = self._extract_text(func)
        
        nc = NormalizedCall(
            target_name=name,
            line_number=call_node.start_point[0] + 1
        )
        
        args = call_node.child_by_field_name("arguments")
        if args:
            for child in args.children:
                if child.is_named and child.type != "comment":
                    nc.arguments.append(self._extract_text(child))
                    
        return nc
