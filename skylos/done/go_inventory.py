"""Static inventory of Go tests.

The ``go test`` counterpart of ``inventory.py`` and ``js_inventory.py``,
read with the tree-sitter Go grammar Skylos already uses for Go quality
checks, so comments and strings never count as tests.

Test files are ``*_test.go`` files outside ``vendor/`` and ``testdata/`` and
outside directories and files whose names begin with ``.`` or ``_``, which
the go tool ignores. A test is a top-level function that ``go test`` runs
without flags, recognised the way ``cmd/go`` recognises it:

* ``TestXxx(t *testing.T)`` and ``FuzzXxx(f *testing.F)``, where ``Xxx``
  does not start with a lower-case letter. ``cmd/go`` refuses to build a
  package whose ``TestXxx`` has another signature, so the parameter type is
  matched as ``*T`` or ``*pkg.T`` without resolving the import.
* ``ExampleXxx()`` with no parameters and no results, when its body ends
  with an ``// Output:`` or ``// Unordered output:`` comment: only those
  run.

Benchmarks and ``TestMain(m *testing.M)`` do not run as tests and are not
inventoried.

A test is identified by its file and function name (``path::TestAdd``).
Each test records a hash of its body tokens (so a moved or renamed test is
not a deletion), the unconditional skip calls in its body and how many
calls in it can fail the test. Test names are unique per package and
``go test`` reports them per package, so a test that moves to another file
of its directory under the same name is the same test, edited or not
(``follow_package_moves``).

Not inventoried yet: subtests (``t.Run``), table-driven cases, conditional
skips, build constraints, testify suites.
"""

from __future__ import annotations

import functools
import hashlib
import posixpath
import re
from dataclasses import dataclass, replace
from pathlib import PurePosixPath

from skylos.done.inventory import TestItem

# Folders whose test files are not this project's own tests: the go tool's
# ``vendor`` and ``testdata``, and vendored code as other_tests.py sees it.
_SKIPPED_DIRS = frozenset({"vendor", "testdata", "node_modules", "third_party"})
# Calls on a testing parameter that mark the test failed.
_FAIL_METHODS = frozenset({"Error", "Errorf", "Fatal", "Fatalf", "Fail", "FailNow"})
# Calls on a testing parameter that skip the rest of the test.
_SKIP_METHODS = frozenset({"Skip", "Skipf", "SkipNow"})
# Calls on a testing parameter that neither fail the test nor hand it to
# code that could.
_NEUTRAL_METHODS = frozenset(
    {
        "Attr",
        "Chdir",
        "Cleanup",
        "Context",
        "Deadline",
        "Failed",
        "Helper",
        "Log",
        "Logf",
        "Name",
        "Output",
        "Parallel",
        "Setenv",
        "Skipped",
        "TempDir",
    }
)
# testing types whose values can fail a test: *T, *F, *B and testing.TB.
_TESTING_POINTER_TYPES = frozenset({"T", "F", "B"})
_TESTING_INTERFACE_TYPES = frozenset({"TB"})
_TESTIFY_PACKAGES = {
    "github.com/stretchr/testify/assert": "assert",
    "github.com/stretchr/testify/require": "require",
}
_OUTPUT_COMMENT = re.compile(r"(?i)^\s*(?:unordered )?output:")
_STRING_NODES = frozenset({"interpreted_string_literal", "raw_string_literal"})


@dataclass(frozen=True)
class GoTestItem(TestItem):
    def marker_key(self, marker: str) -> str:
        # Skip, Skipf and SkipNow all skip the test regardless of the parameter name.
        return "skip"


@dataclass(frozen=True)
class GoTestFile:
    tests: tuple[TestItem, ...] = ()
    clean: bool = True  # parsed without syntax errors


def is_go_test_file(path: str) -> bool:
    return path.endswith("_test.go") and not is_skipped_path(path)


def is_skipped_path(path: str) -> bool:
    """The go tool ignores the file, or it is vendored code."""
    pure = PurePosixPath(path)
    if any(part.startswith((".", "_")) for part in pure.parts):
        return True
    return bool(_SKIPPED_DIRS.intersection(pure.parts[:-1]))


def follow_package_moves(
    base: tuple[TestItem, ...], head: tuple[TestItem, ...]
) -> tuple[TestItem, ...]:
    """Base tests whose file no longer defines them, placed where a head test
    of the same name in the same directory now stands: ``go test`` names a
    test by package and function, not by file. A name defined twice in the
    directory on either side (an internal and an external test package) is
    left for the regular path and body comparison."""

    def unique_tests(
        tests: tuple[TestItem, ...],
    ) -> dict[tuple[str, str], TestItem | None]:
        by_package: dict[tuple[str, str], TestItem | None] = {}
        for test in tests:
            key = (posixpath.dirname(test.path), test.name)
            by_package[key] = None if key in by_package else test
        return by_package

    sources = unique_tests(base)
    targets = unique_tests(head)
    moved = []
    for test in base:
        key = (posixpath.dirname(test.path), test.name)
        target = targets.get(key)
        if sources[key] is None or target is None or test.path == target.path:
            moved.append(test)
            continue
        moved.append(
            replace(test, path=target.path, line=target.line, end_line=target.end_line)
        )
    return tuple(moved)


def collect_go_tests(path: str, source: str | None) -> GoTestFile:
    """Tests in one Go test file (empty when it is not one)."""
    if source is None or not is_go_test_file(path):
        return GoTestFile()
    root = _parse(source)
    if root is None or root.has_error:
        return GoTestFile(clean=False)
    testify = _testify_names(root)
    tests = []
    for node in root.named_children:
        if node.type != "function_declaration":
            continue
        item = _test_item(path, node, testify)
        if item is not None:
            tests.append(item)
    return GoTestFile(tests=tuple(tests))


def _test_item(path: str, node, testify: frozenset[str]) -> TestItem | None:
    name = _text(node.child_by_field_name("name"))
    body = node.child_by_field_name("body")
    if body is None or node.child_by_field_name("result") is not None:
        return None
    params = _parameters(node)
    if _is_test(name, "Test"):
        runs = _single_pointer_param(params, "T")
    elif _is_test(name, "Fuzz"):
        runs = _single_pointer_param(params, "F")
    elif _is_test(name, "Example"):
        runs = not params and _has_output_comment(body)
    else:
        runs = False
    if not runs:
        return None
    tokens = _body_tokens(body)
    dump = " ".join(tokens)
    receiver = _param_name(params[0]) if params else None
    if params:
        assertions = _assertion_count(body, receiver, testify)
    else:
        assertions = 1  # an example checks its printed output
    return GoTestItem(
        path=path,
        classes=(),
        name=name,
        line=node.start_point[0] + 1,
        body_hash=hashlib.sha256(dump.encode("utf-8", "surrogatepass")).hexdigest(),
        body_dump=dump,
        markers=frozenset(_skip_markers(body, receiver)),
        end_line=node.end_point[0] + 1,
        assertions=assertions,
    )


def _is_test(name: str, prefix: str) -> bool:
    """``cmd/go``'s rule: the prefix alone, or followed by anything but a
    lower-case letter (``Testing`` is not a test, ``Test_x`` is)."""
    if not name.startswith(prefix):
        return False
    rest = name[len(prefix) :]
    return not rest or not rest[0].islower()


def _parameters(function) -> list:
    params = function.child_by_field_name("parameters")
    if params is None:
        return []
    return [
        child
        for child in params.named_children
        if child.type in {"parameter_declaration", "variadic_parameter_declaration"}
    ]


def _single_pointer_param(params: list, type_name: str) -> bool:
    """One parameter of type ``*T`` or ``*pkg.T`` (``cmd/go`` does not
    resolve how ``testing`` was imported either)."""
    if len(params) != 1 or params[0].type != "parameter_declaration":
        return False
    if len(params[0].children_by_field_name("name")) > 1:
        return False
    return _pointer_type_name(params[0].child_by_field_name("type")) == type_name


def _pointer_type_name(node) -> str | None:
    if node is None or node.type != "pointer_type" or not node.named_children:
        return None
    return _type_name(node.named_children[0])


def _type_name(node) -> str | None:
    if node is None:
        return None
    if node.type == "type_identifier":
        return _text(node)
    if node.type == "qualified_type":
        return _text(node.child_by_field_name("name"))
    return None


def _param_name(param) -> str | None:
    names = param.children_by_field_name("name")
    if len(names) != 1:
        return None
    name = _text(names[0])
    return None if name == "_" else name


def _has_output_comment(body) -> bool:
    """The body's last comment group starts with ``Output:`` or ``Unordered
    output:``, as ``go/doc`` requires for an example to run."""
    group = []
    code_line = -1
    group_end = -1
    inline = False
    for node in _descendants(body):
        if node.child_count:
            continue
        if node.type != "comment":
            code_line = node.end_point[0]
            group_end = -1
            continue
        if node.start_point[0] > group_end:
            group.clear()
            inline = code_line == node.start_point[0]
        group.append(node)
        # go/parser keeps a comment following code separate from the next line.
        group_end = node.end_point[0] + (0 if inline else 1)
    text = "\n".join(_comment_text(comment) for comment in group).lstrip("\n")
    return bool(_OUTPUT_COMMENT.match(text))


def _comment_text(comment) -> str:
    text = _text(comment)
    if text.startswith("//"):
        return text[2:]
    if text.startswith("/*") and text.endswith("*/"):
        return text[2:-2]
    return text


def _statements(body) -> list:
    """The statements directly in a block (newer grammars wrap them in a
    ``statement_list``)."""
    statements = []
    for child in body.named_children:
        if child.type == "statement_list":
            statements.extend(c for c in child.named_children if c.type != "comment")
        elif child.type != "comment":
            statements.append(child)
    return statements


def _skip_markers(body, receiver: str | None) -> set[str]:
    """Skip calls on the test's own parameter that run whatever happens:
    statements of the body itself, not under a condition, loop or closure."""
    if receiver is None:
        return set()
    markers = set()
    for statement in _statements(body):
        if statement.type != "expression_statement" or not statement.named_children:
            continue
        call = statement.named_children[0]
        method = _method_on(call, {receiver})
        if method in _SKIP_METHODS:
            markers.add(f"{receiver}.{method}()")
    return markers


def _method_on(call, receivers: set[str] | frozenset[str]) -> str | None:
    """``m`` for a call ``x.m(...)`` where ``x`` is one of ``receivers``."""
    if call.type != "call_expression":
        return None
    function = call.child_by_field_name("function")
    if function is None or function.type != "selector_expression":
        return None
    operand = function.child_by_field_name("operand")
    if operand is None or operand.type != "identifier":
        return None
    if _text(operand) not in receivers:
        return None
    return _text(function.child_by_field_name("field"))


def _testify_binding(node, names: set[str]) -> None:
    """Track a local receiver such as a := assert.New(t) in its own block."""
    if node.type == "var_spec":
        targets = node.children_by_field_name("name")
        values = node.child_by_field_name("value")
    else:
        left = node.child_by_field_name("left")
        targets = left.named_children if left is not None else []
        values = node.child_by_field_name("right")
    sources = values.named_children if values is not None else []
    for index, target in enumerate(targets):
        if target.type != "identifier" or _text(target) == "_":
            continue
        if len(sources) == len(targets) and _method_on(sources[index], names) == "New":
            names.add(_text(target))
        else:
            names.discard(_text(target))


def _calls(body, testify: frozenset[str]):
    """Walk calls in source order, keeping local Testify receivers in scope."""
    stack = [(body, set(testify))]
    while stack:
        node, names = stack.pop()
        if testify:
            if node.type in {"block", "if_statement", "for_statement", "func_literal"}:
                names = names.copy()
            if node.type == "func_literal":
                for param in _parameters(node):
                    names.difference_update(
                        _text(n) for n in param.children_by_field_name("name")
                    )
            if node.type in {
                "short_var_declaration",
                "var_spec",
                "assignment_statement",
            }:
                _testify_binding(node, names)
        if node.type == "call_expression":
            yield node, names
        stack.extend((child, names) for child in reversed(node.named_children))


def _testify_method(call, names: set[str]) -> str | None:
    if not names:
        return None
    function = call.child_by_field_name("function")
    if function is not None and function.type == "selector_expression":
        operand = function.child_by_field_name("operand")
        if operand is not None and _method_on(operand, names) == "New":
            return _text(function.child_by_field_name("field"))
    return _method_on(call, names)


def _assertion_count(body, receiver: str | None, testify: frozenset[str]) -> int:
    """Calls in the body (closures included) that can fail the test:
    ``t.Error*``, ``t.Fatal*`` and ``t.Fail*`` on a testing parameter, a
    testify ``assert.*`` or ``require.*`` call, a call that is handed a
    testing parameter (a helper may fail the test through it), and a
    ``t.Run`` whose subtest is not written in place."""
    testing = _testing_names(body)
    if receiver is not None:
        testing.add(receiver)
    count = 0
    for node, names in _calls(body, testify):
        method = _method_on(node, testing)
        if method in _FAIL_METHODS:
            count += 1
            continue
        if method == "Run":
            arguments = _arguments(node)
            if len(arguments) >= 2 and arguments[-1].type != "func_literal":
                count += 1
            continue
        if method is not None and method in _NEUTRAL_METHODS | _SKIP_METHODS:
            continue
        testify_method = _testify_method(node, names)
        if testify_method is not None:
            # New receives t but only constructs the object used for later checks.
            count += int(testify_method != "New")
            continue
        if any(
            argument.type == "identifier" and _text(argument) in testing
            for argument in _arguments(node)
        ):
            count += 1
    return count


def _testing_names(body) -> set[str]:
    """Parameters of closures in the body that hold a testing value
    (``t.Run("x", func(t *testing.T) {...})``)."""
    names = set()
    for node in _descendants(body):
        if node.type != "func_literal":
            continue
        for param in _parameters(node):
            kind = param.child_by_field_name("type")
            pointer = _pointer_type_name(kind)
            plain = _type_name(kind)
            if pointer in _TESTING_POINTER_TYPES or plain in _TESTING_INTERFACE_TYPES:
                names.update(_text(n) for n in param.children_by_field_name("name"))
    names.discard("_")
    return names


def _arguments(call) -> list:
    arguments = call.child_by_field_name("arguments")
    if arguments is None:
        return []
    return [child for child in arguments.named_children if child.type != "comment"]


def _testify_names(root) -> frozenset[str]:
    """Names the file gives testify's ``assert`` and ``require`` packages."""
    names = set()
    for node in _descendants(root):
        if node.type != "import_spec":
            continue
        path = node.child_by_field_name("path")
        default = _TESTIFY_PACKAGES.get(_string_value(path))
        if default is None:
            continue
        alias = node.child_by_field_name("name")
        name = _text(alias) if alias is not None else default
        if name not in {"_", "."}:
            names.add(name)
    return frozenset(names)


def _body_tokens(body) -> list[str]:
    """Tokens of a function body without comments; a string literal is one
    token."""
    tokens: list[str] = []
    stack = [body]
    while stack:
        node = stack.pop()
        if node.type == "comment":
            continue
        if node.type in _STRING_NODES or node.child_count == 0:
            text = _text(node)
            if text and text != "\n":
                tokens.append(text)
            continue
        stack.extend(reversed(node.children))
    return tokens


def _descendants(node):
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def _string_value(node) -> str:
    text = _text(node)
    if len(text) >= 2 and text[0] == text[-1] and text[0] in {'"', "`"}:
        return text[1:-1]
    return text


def _text(node) -> str:
    return node.text.decode("utf-8", errors="replace") if node is not None else ""


def _parse(source: str):
    """Root node of a Go file, or None when the grammar is unavailable."""
    parser = _parser()
    if parser is None:
        return None
    return parser.parse(source.encode("utf-8", errors="surrogatepass")).root_node


@functools.cache
def _parser():
    try:
        from tree_sitter import Parser

        from skylos.visitors.languages.go.quality import GO_LANG
    except ImportError:  # pragma: no cover - tree-sitter is a core dependency
        return None
    return Parser(GO_LANG) if GO_LANG is not None else None
