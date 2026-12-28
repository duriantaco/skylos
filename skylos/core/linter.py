import ast
from collections import defaultdict


def _generic_rules_for(generic, node_type=None):
    return [rule for rule, allowed in generic if not allowed or node_type in allowed]


def _rule_dispatch(rules):
    # Generic rules run in registration order before typed rules. A node
    # filter must preserve that order, including interleaved custom rules.
    generic = []
    by_type = defaultdict(list)
    for rule in rules:
        node_types = getattr(rule, "node_types", None)
        if node_types:
            for node_type in node_types:
                by_type[node_type].append(rule)
        else:
            allowed = getattr(rule, "generic_node_types", ())
            generic.append((rule, allowed))
            for node_type in allowed:
                by_type.setdefault(node_type, [])
    for node_type, typed in by_type.items():
        typed[:0] = _generic_rules_for(generic, node_type)
    return _generic_rules_for(generic), by_type


class LinterVisitor(ast.NodeVisitor):
    def __init__(self, rules, filename):
        self.rules = rules
        self.filename = filename
        self.findings = []
        self.context = {"filename": filename}
        self.generic_rules, self.rules_by_node_type = _rule_dispatch(rules)

    def visit(self, node):
        for rule in self.rules_by_node_type.get(type(node), self.generic_rules):
            results = rule.visit_node(node, self.context)
            if results:
                self.findings.extend(results)

        had_parent = "_parent_node" in self.context
        previous_parent = self.context.get("_parent_node")
        self.context["_parent_node"] = node
        try:
            for child in ast.iter_child_nodes(node):
                self.visit(child)
        finally:
            if had_parent:
                self.context["_parent_node"] = previous_parent
            else:
                self.context.pop("_parent_node", None)
