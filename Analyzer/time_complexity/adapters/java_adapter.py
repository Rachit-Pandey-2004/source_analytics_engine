from tree_sitter import Node
from Analyzer.time_complexity.models import NormalizedFunction, NormalizedLoop, NormalizedCall
from Analyzer.time_complexity.adapters.base import BaseAdapter

class JavaAdapter(BaseAdapter):
    
    def get_functions(self) -> list[NormalizedFunction]:
        functions = []
        for node in self._find_nodes(self.root_node, ("method_declaration", "constructor_declaration")):
            func = self._parse_function(node)
            if func:
                functions.append(func)
        return functions
        
    def _find_nodes(self, node: Node, node_types: tuple) -> list[Node]:
        results = []
        stack = [node]
        while stack:
            n = stack.pop()
            if n.type in node_types:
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
        
        self._traverse_body(body_node, nf.loops, nf.calls)
        return nf
        
    def _traverse_body(self, node: Node, loops_list: list, calls_list: list):
        for child in node.children:
            if child.type in ("for_statement", "enhanced_for_statement", "while_statement", "do_statement"):
                nl = self._parse_loop(child)
                loops_list.append(nl)
            elif child.type == "method_invocation":
                nc = self._parse_call(child)
                if nc:
                    calls_list.append(nc)
                self._traverse_body(child, loops_list, calls_list)
            else:
                self._traverse_body(child, loops_list, calls_list)
                
    def _parse_loop(self, loop_node: Node) -> NormalizedLoop:
        nl = NormalizedLoop(
            loop_type="for" if "for" in loop_node.type else "while",
            line_number=loop_node.start_point[0] + 1,
            raw_text=self._extract_text(loop_node)
        )
        
        if loop_node.type == "enhanced_for_statement":
            nl.bound_type = "container"
        elif loop_node.type == "for_statement":
            cond = loop_node.child_by_field_name("condition")
            if cond:
                text = self._extract_text(cond).strip()
                if ".length" in text or ".size(" in text:
                    nl.bound_type = "container"
                elif any(c.isalpha() for c in text.split("<")[-1].split(">")[-1].strip()):
                    nl.bound_type = "symbolic"
                else:
                    nl.bound_type = "constant"
        elif loop_node.type in ("while_statement", "do_statement"):
            cond = loop_node.child_by_field_name("condition")
            if cond:
                text = self._extract_text(cond).strip()
                if ".length" in text or ".size(" in text:
                    nl.bound_type = "container"
                elif "<" in text or ">" in text:
                    rhs = text.split("<")[-1] if "<" in text else text.split(">")[-1]
                    if any(c.isalpha() for c in rhs.strip()):
                        nl.bound_type = "symbolic"
                    else:
                        nl.bound_type = "constant"

        body = loop_node.child_by_field_name("body")
        if body:
            self._traverse_body(body, nl.inner_loops, nl.calls)
            
        return nl
        
    def _parse_call(self, call_node: Node) -> NormalizedCall:
        name_node = call_node.child_by_field_name("name")
        if not name_node:
            return None
        name = self._extract_text(name_node)
        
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
