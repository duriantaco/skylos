"""Whether a value is already checked where a call passes it on.

A rule proves a check that sits next to the dangerous call. The same check
counts when the dangerous call is in a helper, so the passes that follow a
value into another function ask here before they carry it over. Every answer is
a proof: a value nothing is known about is never called checked."""

from __future__ import annotations

import ast

from skylos.rules.danger.cfg_taint import (
    _UNIVERSAL_SAFE,
    TAINT_CMD,
    TAINT_PATH,
    TAINT_REDIRECT,
    TAINT_SQL,
    TAINT_SSRF,
    TAINT_XSS,
    _dotted_name,
    cfg_taint_enabled,
    get_module_cfg_taint_engine,
)
from skylos.rules.danger.untrusted_sources import UntrustedSourceIndex

_MASKS = {
    "SKY-D211": TAINT_SQL,
    "SKY-D212": TAINT_CMD,
    "SKY-D215": TAINT_PATH,
    "SKY-D216": TAINT_SSRF,
    "SKY-D226": TAINT_XSS,
    "SKY-D227": TAINT_XSS,
    "SKY-D228": TAINT_XSS,
    "SKY-D230": TAINT_REDIRECT,
}
# A planted link defeats a check of the name, but not a choice between the
# program's own names.
_FIXED_CHOICE_RULES = frozenset({"SKY-D324", "SKY-D325"})
_DEFERRED = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.ClassDef,
    ast.Lambda,
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
)
_PATH_BUILDERS = frozenset(
    {
        "os.path.join",
        "posixpath.join",
        "os.path.realpath",
        "os.path.abspath",
        "os.path.normpath",
        "os.fspath",
        "pathlib.Path",
        "pathlib.PurePath",
    }
)


def _carries_input(_node):
    return True


def _calls_in_place(function):
    """Calls that run where they are written, not in a lambda or a loop
    expression with names of its own."""
    pending = list(function.body)
    calls = set()
    while pending:
        node = pending.pop()
        if isinstance(node, _DEFERRED):
            continue
        if isinstance(node, ast.Call):
            calls.add(id(node))
        pending.extend(ast.iter_child_nodes(node))
    return calls


class CheckedArguments:
    """Answers for the calls of one file."""

    def __init__(self, tree, path, project_root=None):
        self.tree = tree
        self.path = path
        self.project_root = project_root
        self._imports = UntrustedSourceIndex(tree)
        self._calls = {}
        self._answers = {}
        self._hosts = None
        self._checked_paths = None

    def proves(self, rule_id, function, call, argument, carries_input=_carries_input):
        """``argument`` is harmless for ``rule_id`` when ``call`` runs.
        ``carries_input`` tells the parts of a path that hold input from the
        parts the program chose itself."""
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return False
        key = (rule_id, id(call), id(argument))
        if key not in self._answers:
            self._answers[key] = self._is_proven(
                rule_id, function, call, argument, carries_input
            )
        return self._answers[key]

    def proves_value(self, rule_id, function, call, argument):
        """The text of ``argument`` itself is harmless: a choice between
        constants, a plain identifier, a number. Says nothing about folders or
        hosts."""
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return False
        fact = self._fact(function, call, argument)
        if fact is None:
            return False
        if rule_id in _FIXED_CHOICE_RULES:
            return fact.is_fixed_choice()
        mask = _MASKS.get(rule_id)
        if mask is None or mask == TAINT_PATH:
            return not fact.taint and bool(fact.safe_flags & _UNIVERSAL_SAFE)
        return fact.is_proven_safe_for(mask)

    def _fact(self, function, call, argument):
        if not cfg_taint_enabled() or not self._runs_in_place(function, call):
            return None
        flow = self._engine().analyze_function(function)
        return None if flow.aborted_budget else flow.expr_fact_at(argument, call)

    def _runs_in_place(self, function, call):
        if id(function) not in self._calls:
            self._calls[id(function)] = _calls_in_place(function)
        return id(call) in self._calls[id(function)]

    def _is_proven(self, rule_id, function, call, argument, carries_input):
        if self.proves_value(rule_id, function, call, argument):
            return True
        if not self._runs_in_place(function, call):
            return False
        if rule_id == "SKY-D216":
            return self._host_is_pinned(function, call, argument)
        if rule_id == "SKY-D215":
            return self._path_is_checked(argument, function, carries_input)
        return False

    def _engine(self):
        return get_module_cfg_taint_engine(
            self.tree, self.path, project_root=self.project_root
        )

    def _host_is_pinned(self, function, call, argument):
        if self._hosts is None:
            from skylos.rules.danger.danger_net.ssrf_flow import url_host_checks

            self._hosts = url_host_checks(self.tree, self.path, self.project_root)
        return self._hosts.host_is_pinned(function, call, argument)

    def _path_is_checked(self, node, function, carries_input):
        if self._checked_paths is None:
            from skylos.rules.danger.danger_fs.path_flow import checked_path_values

            self._checked_paths = checked_path_values(
                self.tree, self.path, self.project_root
            )
        if id(node) in self._checked_paths:
            return True
        parts = self._path_parts(node, function)
        if parts is None:
            return not carries_input(node)
        return all(
            self._path_is_checked(part, function, carries_input) for part in parts
        )

    def _path_parts(self, node, function):
        if isinstance(node, ast.Constant):
            return []
        if isinstance(node, ast.JoinedStr):
            return [
                part.value for part in node.values if isinstance(part, ast.FormattedValue)
            ]
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div)):
            return [node.left, node.right]
        if isinstance(node, ast.Call) and self._builds_path(node, function):
            return node.args
        return None

    def _builds_path(self, node, function):
        name = _dotted_name(node.func)
        if name is None or node.keywords:
            return False
        if any(isinstance(arg, ast.Starred) for arg in node.args):
            return False
        if name == "str":
            return self._engine()._builtin_node_is_stable(node.func)
        return self._imports.resolved_import(function, name) in _PATH_BUILDERS
