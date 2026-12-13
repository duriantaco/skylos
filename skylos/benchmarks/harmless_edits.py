"""Edits that leave a program's behaviour alone.

Each edit takes a file's text and suffix and returns the edited text, or None
when it does not apply to that file.
"""

from __future__ import annotations

import ast
from collections.abc import Callable

_SLASH_COMMENTS = frozenset(
    ".cpp .cs .dart .go .java .js .jsx .kt .mjs .cjs .rs .swift .ts .tsx .mts .cts".split()
)
_HASH_COMMENTS = frozenset(".py .rb .sh .yaml .yml".split())
_SUPPRESSIONS = ("skylos:", "noqa", "nosec", "pragma", "type: ignore")
_NOTE = ("A note that says nothing about the code.", "", "It only moves lines down.")


def move_lines_down(text: str, suffix: str) -> str | None:
    if suffix in _SLASH_COMMENTS:
        mark = "//"
    elif suffix in _HASH_COMMENTS:
        mark = "#"
    elif suffix == ".php" and text.startswith("<?php\n"):
        mark = "//"
    else:
        return None
    head, body = "", text
    if text.startswith(("#!", "<?php")):
        head, _, body = text.partition("\n")
        head += "\n"
    note = "".join(f"{mark} {line}".rstrip() + "\n" for line in _NOTE)
    return f"{head}{note}\n{body}"


def windows_line_endings(text: str, suffix: str) -> str | None:
    if suffix == ".sh" or "\r" in text:
        return None
    if suffix in _SLASH_COMMENTS | _HASH_COMMENTS or suffix == ".php":
        return text.replace("\n", "\r\n")
    return None


_UNRELATED = {
    ".cs": "\npublic class UnrelatedTotals { public int Twice(int n) { return n + n; } }\n",
    ".go": "\nfunc unrelatedTwice(n int) int { return n + n }\n",
    ".java": "\nclass UnrelatedTotals { int twice(int n) { return n + n; } }\n",
    ".js": "\nfunction unrelatedTwice(n) { return n + n; }\n",
    ".kt": "\nfun unrelatedTwice(n: Int): Int = n + n\n",
    ".py": "\n\ndef unrelated_twice(number):\n    return number + number\n",
    ".rb": "\ndef unrelated_twice(number)\n  number + number\nend\n",
    ".rs": "\nfn unrelated_twice(n: u32) -> u32 { n + n }\n",
    ".ts": "\nfunction unrelatedTwice(n: number): number { return n + n; }\n",
}


def add_unrelated_function(text: str, suffix: str) -> str | None:
    addition = _UNRELATED.get(suffix)
    if addition is None or not text.strip():
        return None
    return text.rstrip("\n") + "\n" + addition


def _parse(text: str, suffix: str) -> ast.Module | None:
    if suffix != ".py" or any(word in text for word in _SUPPRESSIONS):
        return None
    try:
        return ast.parse(text)
    except (SyntaxError, ValueError):
        return None


def reformat(text: str, suffix: str) -> str | None:
    tree = _parse(text, suffix)
    return None if tree is None else ast.unparse(tree) + "\n"


class _ReturnThroughName(ast.NodeTransformer):
    def visit_Return(self, node: ast.Return):
        if not isinstance(node.value, ast.Call):
            return node
        return [
            ast.Assign([ast.Name("outcome", ast.Store())], node.value),
            ast.Return(ast.Name("outcome", ast.Load())),
        ]


def return_through_name(text: str, suffix: str) -> str | None:
    tree = _parse(text, suffix)
    if tree is None or "outcome" in text:
        return None
    changed = ast.fix_missing_locations(_ReturnThroughName().visit(tree))
    return ast.unparse(changed) + "\n"


class _TryAroundBody(ast.NodeTransformer):
    def _wrap(self, node):
        self.generic_visit(node)
        start = 1 if ast.get_docstring(node, clean=False) is not None else 0
        body = node.body[start:]
        if not body or any(isinstance(n, (ast.Global, ast.Nonlocal)) for n in body):
            return node
        node.body[start:] = [ast.Try(body, [], [], [ast.Pass()])]
        return node

    visit_FunctionDef = _wrap
    visit_AsyncFunctionDef = _wrap


def try_around_body(text: str, suffix: str) -> str | None:
    tree = _parse(text, suffix)
    if tree is None:
        return None
    return ast.unparse(ast.fix_missing_locations(_TryAroundBody().visit(tree))) + "\n"


EDITS: dict[str, Callable[[str, str], str | None]] = {
    "move_lines_down": move_lines_down,
    "windows_line_endings": windows_line_endings,
    "add_unrelated_function": add_unrelated_function,
    "reformat": reformat,
    "return_through_name": return_through_name,
    "try_around_body": try_around_body,
}
