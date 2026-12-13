"""Request data that reaches a process, a URL or a file path in Dart."""

from __future__ import annotations

import re
from pathlib import Path

from .fixed_values import FunctionNames, Library, descendants, first_child, text
from .sinks import COMMAND, MESSAGES, PATH, SINK_WORDS, URL, sinks
from .value_flow import Flow
from .value_levels import DIGITS, HOSTED, TEXT, Levels

_TAINT_NAME_RE = re.compile(
    r"(arg|cmd|command|file|filename|input|name|path|payload|request|url|uri)",
    re.I,
)
_SIGNATURES = frozenset({"function_signature", "method_signature"})
# Digits cannot leave a folder or a shell word, but they can be an address.
_DANGEROUS = {
    COMMAND: frozenset({HOSTED, TEXT}),
    PATH: frozenset({HOSTED, TEXT}),
    URL: frozenset({DIGITS, TEXT}),
}


def _functions(root):
    """(signature, body) of every function and method outside another one."""
    pending = [root]
    while pending:
        node = pending.pop()
        previous = node.prev_sibling
        signature = _function_signature(previous) if previous is not None else None
        if node.type == "function_body" and signature is not None:
            yield signature, node
        elif node.type not in _SIGNATURES:
            pending.extend(node.children)


def _function_signature(node):
    if node.type not in _SIGNATURES:
        return None
    return next((p for p in descendants(node) if p.type == "function_signature"), None)


def _tainted_parameters(signature):
    parameters = first_child(signature, "formal_parameter_list")
    names = set()
    for part in descendants(parameters) if parameters is not None else ():
        if part.type == "formal_parameter":
            identifiers = [p for p in descendants(part) if p.type == "identifier"]
            names.update(text(identifier) for identifier in identifiers[-1:])
    return {name for name in names if _TAINT_NAME_RE.search(name)}


class _FileScan:
    def __init__(self, root, file_path):
        self.root = root
        self.file = str(Path(file_path))
        self.findings = {}

    def run(self):
        functions = [
            (signature, body)
            for signature, body in _functions(self.root)
            if SINK_WORDS.search(body.text)
        ]
        library = Library(self.root) if functions else None
        for signature, body in functions:
            names = FunctionNames(library, signature, body)
            levels = Levels(names)
            flow = Flow(names, levels, self._reporter(levels))
            env = dict.fromkeys(_tainted_parameters(signature), TEXT)
            flow.run(body, env)
        return list(self.findings.values())

    def _reporter(self, levels):
        def report(statement, nodes, env):
            for rule, arguments in sinks(nodes):
                reached = {levels.chain([node], env) for node in arguments}
                if reached & _DANGEROUS[rule]:
                    self._add(rule, statement)

        return report

    def _add(self, rule, node):
        line = node.start_point[0] + 1
        self.findings.setdefault(
            (rule, line),
            {
                "rule_id": rule,
                "severity": "HIGH",
                "message": MESSAGES[rule],
                "file": self.file,
                "line": line,
                "col": node.start_point[1],
                "category": "danger",
            },
        )


def scan_danger(root_node, file_path: str) -> list[dict]:
    return [] if root_node is None else _FileScan(root_node, file_path).run()
