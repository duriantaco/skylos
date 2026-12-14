"""Request data that reaches a process, a URL or a file path in Dart."""

from __future__ import annotations

import re
from pathlib import Path

from .fixed_values import FunctionNames, Library, descendants, first_child, text
from .request_flow import RequestFlow, checked_later, decisive
from .request_levels import RequestLevels
from .request_reads import RequestReads
from .request_types import RequestTypes
from .rule_levels import COMMAND, DIGITS, HOSTED, NORMAL, PATH, ROOTED, ROUTED, TEXT, URL
from .sinks import MESSAGES, SINK_WORDS, sinks
from .value_flow import Flow
from .value_levels import Levels

_TAINT_NAME_RE = re.compile(
    r"(arg|cmd|command|file|filename|input|name|path|payload|request|url|uri)",
    re.I,
)
_SIGNATURES = frozenset({"function_signature", "method_signature"})
_ANY_TEXT = frozenset({HOSTED, ROUTED, ROOTED, NORMAL, TEXT})
# Digits cannot leave a folder or a shell word, but they can be an address.
_DANGEROUS = {
    COMMAND: _ANY_TEXT,
    PATH: _ANY_TEXT,
    URL: _ANY_TEXT - {HOSTED} | {DIGITS},
}


def _functions(root):
    """(signature, body) of every function outside another one, and of every
    getter, constructor and closure with the functions inside it."""
    pending = [root]
    while pending:
        node = pending.pop()
        previous = node.prev_sibling
        signature = _function_signature(previous) if previous is not None else None
        if node.type == "function_body" and signature is not None:
            yield signature, node
            continue
        if node.type == "function_body" and previous is not None:
            yield previous, node
        elif node.type == "function_expression":
            yield node, node.child_by_field_name("body")
        if node.type not in _SIGNATURES:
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


def _reached(levels, arguments, env):
    return any(levels.chain([node], env) in _DANGEROUS[levels.rule] for node in arguments)


class _FileScan:
    def __init__(self, root, file_path):
        self.root = root
        self.file = str(Path(file_path))
        self.findings = {}

    def run(self):
        functions = [
            (signature, body, rules)
            for signature, body in _functions(self.root)
            if (rules := [r for r in MESSAGES if SINK_WORDS[r].search(body.text)])
        ]
        if functions:
            library = Library(self.root)
            types = RequestTypes(self.root, library.classes)
            for signature, body, rules in functions:
                names = FunctionNames(library, signature, body)
                self._scan_function(names, types, (signature, body), rules)
        return list(self.findings.values())

    def _scan_function(self, names, types, function, rules):
        signature, body = function
        parts = [*descendants(signature), *descendants(body)]
        reads = RequestReads(types, names, parts)
        for rule in rules:
            if signature.type == "function_signature":
                self._follow_names(Levels(names, reads, rule), signature, body)
            if reads.names:
                self._follow_requests(RequestLevels(names, reads, rule), signature, body)

    def _follow_names(self, levels, signature, body):
        """Parameters whose name says that they come from outside."""

        def report(statement, nodes, env):
            for rule, arguments, state in sinks(nodes, env, levels):
                if rule == levels.rule and _reached(levels, arguments, state):
                    self._add(rule, statement)

        env = dict.fromkeys(_tainted_parameters(signature), TEXT)
        routed = levels.reads.parameters(signature, levels.rule)
        env.update({name: level for name, level in routed.items() if name in env})
        Flow(levels.names, levels, report).run(body, env)

    def _follow_requests(self, levels, signature, body):
        """Parameters and variables that hold a request by their type."""

        def report(statement, nodes, env):
            for rule, arguments, state in sinks(nodes, env, levels):
                if (
                    rule == levels.rule
                    and _reached(levels, decisive(rule, arguments), state)
                    and not checked_later(statement, body)
                ):
                    self._add(rule, statement)

        values = levels.reads.parameters(signature, levels.rule)
        env = {name: level for name, level in values.items() if level}
        RequestFlow(levels.names, levels, report).run(body, env)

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
