import ast
from pathlib import Path
from typing import Any
from skylos.constants import TEST_IMPORT_RE, TEST_DECOR_RE, TEST_FILE_RE


_TEST_LIFECYCLE_NAMES = frozenset(
    {
        "setUp",
        "tearDown",
        "setUpClass",
        "tearDownClass",
        "setUpModule",
        "tearDownModule",
    }
)


class TestAwareVisitor:
    def __init__(self, filename: str | Path | None = None) -> None:
        self.is_test_file = False
        self.test_decorated_lines = set()

        if filename and TEST_FILE_RE.search(str(filename)):
            self.is_test_file = True

    def visit(self, node: ast.AST) -> Any:
        if isinstance(node, ast.Module):
            self._scan_statements(node.body)
            return None
        method = "visit_" + node.__class__.__name__
        visitor = getattr(self, method, self.generic_visit)
        return visitor(node)

    def _push_child_stmts(self, stack: list[ast.stmt], stmt: ast.stmt) -> None:
        for attr in ("finalbody", "orelse", "body"):
            sub = getattr(stmt, attr, None)
            if sub:
                stack.extend(reversed(sub))
        for container_attr in ("handlers", "cases"):
            items = getattr(stmt, container_attr, None)
            if items:
                for item in reversed(items):
                    if item.body:
                        stack.extend(reversed(item.body))

    def _scan_statements(self, body: list[ast.stmt]) -> None:
        stack: list[ast.stmt] = list(reversed(body))
        while stack:
            stmt = stack.pop()
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._check_function(stmt)
                if stmt.body:
                    stack.extend(reversed(stmt.body))
                continue
            self._push_child_stmts(stack, stmt)

    def _check_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        name = node.name
        if (
            name.startswith(("test_", "setup", "teardown"))
            or name.endswith("_test")
            or name in _TEST_LIFECYCLE_NAMES
        ):
            self.test_decorated_lines.add(node.lineno)
            return

        for deco in node.decorator_list:
            deco_name = self._decorator_name(deco)
            if deco_name and (
                TEST_DECOR_RE.match(deco_name)
                or "pytest" in deco_name
                or "fixture" in deco_name
            ):
                self.test_decorated_lines.add(node.lineno)
                return

    def generic_visit(self, node: ast.AST) -> None:
        for field, value in ast.iter_fields(node):
            if isinstance(value, list):
                for item in value:
                    if isinstance(item, ast.AST):
                        self.visit(item)
            elif isinstance(value, ast.AST):
                self.visit(value)

    def visit_Import(self, node: ast.Import) -> None:
        if self.is_test_file:
            for alias in node.names:
                if TEST_IMPORT_RE.match(alias.name):
                    pass
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if self.is_test_file:
            if node.module and TEST_IMPORT_RE.match(node.module):
                pass
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self._check_function(node)
        self._scan_statements(node.body)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.visit_FunctionDef(node)

    def _decorator_name(self, deco: ast.AST) -> str:
        if isinstance(deco, ast.Name):
            return deco.id
        if isinstance(deco, ast.Attribute):
            parent = self._decorator_name(deco.value)
            return f"{parent}.{deco.attr}" if parent else deco.attr
        return ""
