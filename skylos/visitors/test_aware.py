import ast
from pathlib import Path
from typing import Any
from skylos.constants import TEST_IMPORT_RE, TEST_DECOR_RE, TEST_FILE_RE

_UNITTEST_LIFECYCLE_NAMES = frozenset(
    {
        "setUp",
        "tearDown",
        "setUpClass",
        "tearDownClass",
        "setUpModule",
        "tearDownModule",
    }
)
_UNITTEST_DECORATORS = frozenset({"skip", "skipIf", "skipUnless", "expectedFailure"})


class TestAwareVisitor:
    def __init__(self, filename: str | Path | None = None) -> None:
        self.filename = str(filename) if filename else ""
        self.is_test_file = False
        self.test_decorated_lines: set[int] = set()
        self._scope_stack: list[str] = []
        self._testcase_classes: set[str] = set()
        self._pytest_aliases: set[str] = {"pytest"}
        self._unittest_aliases: set[str] = {"unittest"}
        self._imported_test_decorators: set[str] = set()
        self._imported_mark_aliases: set[str] = set()

        if self.filename:
            matched = bool(TEST_FILE_RE.search(self.filename))
            basename = Path(self.filename).name.lower()
            is_named_test = basename == "conftest.py" or (
                basename.startswith("test_") and basename.endswith(".py")
            )
            if matched or is_named_test:
                self.is_test_file = True

    def visit(self, node: ast.AST) -> Any:
        method = "visit_" + node.__class__.__name__
        visitor = getattr(self, method, self.generic_visit)
        return visitor(node)

    def generic_visit(self, node: ast.AST) -> None:
        for _field, value in ast.iter_fields(node):
            if isinstance(value, list):
                for item in value:
                    if isinstance(item, ast.AST):
                        self.visit(item)
            elif isinstance(value, ast.AST):
                self.visit(value)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if self.is_test_file:
                TEST_IMPORT_RE.match(alias.name)
            bound = alias.asname or alias.name.split(".", 1)[0]
            if alias.name == "pytest":
                self._pytest_aliases.add(bound)
            elif alias.name == "unittest":
                self._unittest_aliases.add(bound)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module:
            if self.is_test_file:
                TEST_IMPORT_RE.match(node.module)
            root = node.module.split(".", 1)[0]
            for alias in node.names:
                self._record_from_import_alias(root, alias)
        self.generic_visit(node)

    def _record_from_import_alias(self, root: str, alias: ast.alias) -> None:
        bound = alias.asname or alias.name
        if alias.name == "TestCase" or alias.name.endswith("TestCase"):
            self._testcase_classes.add(bound)
        if root in ("pytest", "_pytest"):
            if alias.name == "fixture":
                self._imported_test_decorators.add(bound)
            elif alias.name == "mark":
                self._imported_mark_aliases.add(bound)
        elif root == "unittest" and alias.name in _UNITTEST_DECORATORS:
            self._imported_test_decorators.add(bound)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        is_testcase = any(self._is_testcase_base(base) for base in node.bases)
        if is_testcase:
            self._testcase_classes.add(node.name)
        self._scope_stack.append("testcase" if is_testcase else "class")
        try:
            self.generic_visit(node)
        finally:
            self._scope_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        allow_name_pattern = (
            not self.filename
            or self.is_test_file
            or (bool(self._scope_stack) and self._scope_stack[-1] == "testcase")
        )
        if allow_name_pattern and self._is_test_name(node.name):
            self.test_decorated_lines.add(node.lineno)

        for deco in node.decorator_list:
            name = self._decorator_name(deco)
            if name and self._is_test_decorator(name):
                self.test_decorated_lines.add(node.lineno)

        self._scope_stack.append("function")
        try:
            self.generic_visit(node)
        finally:
            self._scope_stack.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.visit_FunctionDef(node)

    def _is_testcase_base(self, base: ast.expr) -> bool:
        while isinstance(base, ast.Subscript):
            base = base.value
        name = self._decorator_name(base)
        if not name:
            return False
        simple = name.rsplit(".", 1)[-1]
        return (
            simple == "TestCase"
            or simple.endswith("TestCase")
            or simple in self._testcase_classes
        )

    def _is_test_name(self, name: str) -> bool:
        return (
            name.startswith("test_")
            or name.endswith("_test")
            or name.startswith("setup")
            or name.startswith("teardown")
            or name in _UNITTEST_LIFECYCLE_NAMES
        )

    def _is_test_decorator(self, name: str) -> bool:
        if not self.filename or self.is_test_file:
            return bool(
                TEST_DECOR_RE.match(name) or "pytest" in name or "fixture" in name
            )
        return self._is_verified_production_decorator(name)

    def _is_verified_production_decorator(self, name: str) -> bool:
        if name in self._imported_test_decorators:
            return True
        head, sep, rest = name.partition(".")
        if not sep:
            return False
        if head in self._imported_mark_aliases or head in self._unittest_aliases:
            return True
        return head in self._pytest_aliases and (
            rest == "fixture" or rest == "mark" or rest.startswith("mark.")
        )

    def _decorator_name(self, deco: ast.AST) -> str:
        if isinstance(deco, ast.Call):
            return self._decorator_name(deco.func)
        if isinstance(deco, ast.Name):
            return deco.id
        if isinstance(deco, ast.Attribute):
            parent = self._decorator_name(deco.value)
            return f"{parent}.{deco.attr}" if parent else deco.attr
        return ""
