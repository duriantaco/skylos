from __future__ import annotations

import ast
from bisect import bisect_right
from keyword import iskeyword as _is_python_keyword
import re
import sys
from contextlib import contextmanager
from pathlib import Path
from collections import Counter, defaultdict
from skylos.analysis.control_flow import (
    evaluate_static_bool,
    evaluate_static_condition,
    extract_constant_string,
)

_DEFAULT_EVALUATE_STATIC_CONDITION = evaluate_static_condition
from skylos.analysis.implicit_refs import (
    _compile_pattern_ref as _compile_name_glob,
    is_specific_name_pattern,
    pattern_tracker,
)
from skylos.analysis.python_imports import is_lazy_import, lazy_module_settings
from skylos.deadcode._reachability_bindings import bound_names, namespace_name
from skylos.deadcode._reachability_receivers import _plain_class
from skylos.visitors.registration_decorators import (
    collect_local_registration_decorators,
)
from skylos.visitors.framework_aware import is_registration_decorator
from skylos.visitors.stdlib_callbacks import local_callbacks
from typing import Any, NamedTuple, Optional, Union

# Django field constructors used by the class metaclass.
ORM_DECLARATIVE_CONSTRUCTORS = frozenset(
    {
        # Django / django-modelcluster / django-taggit relations
        "ForeignKey",
        "ParentalKey",
        "GenericRelation",
        "GenericForeignKey",
        "TaggableManager",
        "ClusterTaggableManager",
    }
)
# ``models.CharField(...)``, ``forms.EmailField(...)``, Wagtail's
# ``RichTextField``/``StreamField``, DRF serializer fields: a class attribute
# built by a ``*Field`` constructor is collected by the class's metaclass.
_FIELD_CONSTRUCTOR_RE = re.compile(r"^[A-Z][A-Za-z0-9]*Field$")

PYTHON_BUILTINS = {
    "print",
    "len",
    "str",
    "int",
    "float",
    "list",
    "dict",
    "set",
    "tuple",
    "range",
    "open",
    "reversed",
    "super",
    "object",
    "type",
    "enumerate",
    "zip",
    "map",
    "filter",
    "sorted",
    "sum",
    "min",
    "next",
    "iter",
    "bytes",
    "bytearray",
    "format",
    "round",
    "abs",
    "complex",
    "hash",
    "id",
    "bool",
    "callable",
    "getattr",
    "max",
    "all",
    "any",
    "setattr",
    "hasattr",
    "isinstance",
    "globals",
    "locals",
    "vars",
    "dir",
    "property",
    "classmethod",
    "staticmethod",
}

DYNAMIC_PATTERNS = {"getattr", "globals", "eval", "exec"}
_MODULE_NAME_STRING = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
_NAMED_MODULE_LOADERS = frozenset({"import_module", "__import__", "run_module"})
_PATH_MODULE_LOADERS = frozenset(
    {
        "run_path",
        "spec_from_file_location",
        "load_source",
        "SourceFileLoader",
        "module_from_spec",
    }
)
_LITERAL_RECEIVERS = (
    ast.Constant,
    ast.JoinedStr,
    ast.List,
    ast.Tuple,
    ast.Dict,
    ast.Set,
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
)
_FRAME_INTROSPECTION_CALLS = {
    ("sys", "_getframe"),
    ("inspect", "currentframe"),
    ("inspect", "stack"),
    ("inspect", "trace"),
}


def _reads_locals_dynamically(node: ast.Call) -> bool:
    func = node.func
    if isinstance(func, ast.Name):
        if func.id in ("locals", "eval", "exec"):
            return True
        return func.id == "vars" and not node.args
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        return (func.value.id, func.attr) in _FRAME_INTROSPECTION_CALLS
    return False
IMPORT_FALLBACK_EXCEPTIONS = {"ImportError", "ModuleNotFoundError"}

OVERRIDE_DECORATORS = {
    "override",
    "typing.override",
    "typing_extensions.override",
}

NUMBA_OVERLOAD_DECORATORS = {
    "numba.extending.overload",
    "numba.extending.overload_method",
    "numba.extending.overload_attribute",
}

IMPLICIT_DUNDERS = {
    "__init__",
    "__new__",
    "__del__",
    "__init_subclass__",
    "__repr__",
    "__str__",
    "__bytes__",
    "__format__",
    "__eq__",
    "__ne__",
    "__lt__",
    "__le__",
    "__gt__",
    "__ge__",
    "__hash__",
    "__getattr__",
    "__getattribute__",
    "__setattr__",
    "__delattr__",
    "__dir__",
    "__get__",
    "__set__",
    "__delete__",
    "__set_name__",
    "__len__",
    "__length_hint__",
    "__getitem__",
    "__setitem__",
    "__delitem__",
    "__missing__",
    "__iter__",
    "__reversed__",
    "__contains__",
    "__add__",
    "__sub__",
    "__mul__",
    "__matmul__",
    "__truediv__",
    "__floordiv__",
    "__mod__",
    "__divmod__",
    "__pow__",
    "__lshift__",
    "__rshift__",
    "__and__",
    "__xor__",
    "__or__",
    "__neg__",
    "__pos__",
    "__abs__",
    "__invert__",
    "__complex__",
    "__int__",
    "__float__",
    "__index__",
    "__round__",
    "__radd__",
    "__rsub__",
    "__rmul__",
    "__rmatmul__",
    "__rtruediv__",
    "__rfloordiv__",
    "__rmod__",
    "__rdivmod__",
    "__rpow__",
    "__rlshift__",
    "__rrshift__",
    "__rand__",
    "__rxor__",
    "__ror__",
    "__iadd__",
    "__isub__",
    "__imul__",
    "__imatmul__",
    "__itruediv__",
    "__ifloordiv__",
    "__imod__",
    "__ipow__",
    "__ilshift__",
    "__irshift__",
    "__iand__",
    "__ixor__",
    "__ior__",
    "__enter__",
    "__exit__",
    "__aenter__",
    "__aexit__",
    "__call__",
    "__await__",
    "__aiter__",
    "__anext__",
    "__prepare__",
    "__class_getitem__",
    "__reduce__",
    "__reduce_ex__",
    "__getstate__",
    "__setstate__",
    "__getnewargs__",
    "__getnewargs_ex__",
    "__copy__",
    "__deepcopy__",
    "__bool__",
    "__next__",
    "__fspath__",
    "__sizeof__",
    "__trunc__",
    "__floor__",
    "__ceil__",
    "__instancecheck__",
    "__subclasscheck__",
    "__subclasshook__",
    "__mro_entries__",
    "__buffer__",
    "__release_buffer__",
    # dataclasses and attrs call these from the generated __init__.
    "__post_init__",
    "__attrs_pre_init__",
    "__attrs_post_init__",
}

# printf-style conversion specifiers ("handle_%s" % name, "%(kind)s_view" % d).
_PRINTF_CONVERSION_RE = re.compile(
    r"%(?:\([^)]*\))?[#0 +\-]*(?:\*|\d+)?(?:\.(?:\*|\d+))?[hlL]?[diouxXeEfFgGcrsa%]"
)
_SEQUENCE_WRAPPERS = {"sorted", "list", "set", "tuple", "reversed", "iter", "frozenset"}
# Annotations whose first type argument is the element a loop yields.
_ITERABLE_ANNOTATIONS = {
    "Iterable",
    "Iterator",
    "Generator",
    "AsyncIterable",
    "AsyncIterator",
    "AsyncGenerator",
    "Collection",
    "Sequence",
    "MutableSequence",
    "AbstractSet",
    "Set",
    "FrozenSet",
    "List",
    "Tuple",
    "list",
    "set",
    "frozenset",
    "tuple",
}

METACLASS_BASES = {"ABCMeta", "EnumMeta", "type"}
DJANGO_CHOICES_BASES = {"TextChoices", "IntegerChoices"}


def _is_intentional_discard_name(name: str) -> bool:
    if name == "_":
        return True
    if name.startswith("__"):
        return False
    if name.startswith("_"):
        return True
    return False


def _is_not_implemented_error(expr: ast.expr | None) -> bool:
    if isinstance(expr, ast.Call):
        expr = expr.func
    if isinstance(expr, ast.Name):
        return expr.id == "NotImplementedError"
    return isinstance(expr, ast.Attribute) and expr.attr == "NotImplementedError"


def _has_signature_stub_body(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> bool:
    """Return whether a function only declares an interface contract."""
    body = list(node.body)
    has_docstring = bool(
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    )
    if has_docstring:
        body = body[1:]

    if not body:
        return has_docstring

    if len(body) != 1:
        return False

    stmt = body[0]
    if isinstance(stmt, ast.Pass):
        return has_docstring
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and stmt.value.value is Ellipsis
    ) or (
        isinstance(stmt, ast.Raise) and _is_not_implemented_error(stmt.exc)
    )


def _is_stub_value(node: ast.AST | None) -> bool:
    """Recognize declaration values, not expressions that run an implementation."""
    if node is None or isinstance(node, ast.Constant):
        return True
    return (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, (ast.UAdd, ast.USub))
        and isinstance(node.operand, ast.Constant)
        and isinstance(node.operand.value, (int, float, complex))
    )


def _is_stub_declaration(node: ast.AST) -> bool:
    """Recognize non-concrete declarations in a Python type stub."""
    if isinstance(node, ast.AnnAssign):
        return isinstance(node.target, ast.Name) and _is_stub_value(node.value)
    if isinstance(node, ast.Assign):
        return (
            all(isinstance(target, ast.Name) for target in node.targets)
            and isinstance(node.value, ast.Constant)
            and node.value.value is Ellipsis
        )
    if isinstance(node, ast.If):
        # Stubs may select declarations by version/platform or TYPE_CHECKING.
        # Calls, comprehensions and assignment expressions are not such guards.
        condition_nodes = (
            ast.Name,
            ast.Attribute,
            ast.Subscript,
            ast.Slice,
            ast.Tuple,
            ast.List,
            ast.Constant,
            ast.Compare,
            ast.BoolOp,
            ast.UnaryOp,
            ast.Load,
            ast.cmpop,
            ast.And,
            ast.Or,
            ast.Not,
            ast.UAdd,
            ast.USub,
        )
        return all(
            isinstance(part, condition_nodes) for part in ast.walk(node.test)
        ) and all(
            _is_stub_declaration(statement) for statement in [*node.body, *node.orelse]
        )
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        body = node.body
        if (
            body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            body = body[1:]
        if isinstance(node, ast.ClassDef):
            return all(_is_stub_declaration(statement) for statement in body)
        return (
            len(body) == 1
            and isinstance(body[0], ast.Expr)
            and _is_stub_declaration(body[0])
        )
    return (
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Constant)
        and node.value.value is Ellipsis
    )


_NAME_PATTERN_RE = re.compile(r"[A-Za-z0-9_*]+")


def _module_wrapper_names(module: ast.Module) -> set[str]:
    names = set()
    for stmt in module.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            names.add(stmt.name)
    for stmt in module.body:
        if not isinstance(stmt, ast.Assign):
            continue
        value = stmt.value
        if not (
            isinstance(value, ast.Lambda)
            or (isinstance(value, ast.Name) and value.id in names)
        ):
            continue
        for target in stmt.targets:
            if isinstance(target, ast.Name):
                names.add(target.id)
    return names


def _module_binds_name(module: ast.Module, target_name: str) -> bool:
    class BindingProbe(ast.NodeVisitor):
        def __init__(self) -> None:
            self.found = False

        def visit_Name(self, node: ast.Name) -> None:
            if node.id == target_name and isinstance(node.ctx, (ast.Store, ast.Del)):
                self.found = True

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            if node.name == target_name:
                self.found = True
            self._visit_function_header(node)

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            if node.name == target_name:
                self.found = True
            self._visit_function_header(node)

        def visit_ClassDef(self, node: ast.ClassDef) -> None:
            if node.name == target_name:
                self.found = True
            for decorator in node.decorator_list:
                self.visit(decorator)
            for base in node.bases:
                self.visit(base)
            for keyword in node.keywords:
                self.visit(keyword.value)

        def _visit_function_header(
            self,
            node: ast.FunctionDef | ast.AsyncFunctionDef,
        ) -> None:
            for decorator in node.decorator_list:
                self.visit(decorator)
            for default in node.args.defaults:
                self.visit(default)
            for default in node.args.kw_defaults:
                if default is not None:
                    self.visit(default)

        def visit_Import(self, node: ast.Import) -> None:
            self.found = self.found or any(
                (imported.asname or imported.name.split(".", 1)[0])
                == target_name
                for imported in node.names
            )

        def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
            self.found = self.found or any(
                (imported.asname or imported.name) == target_name
                for imported in node.names
            )

        def visit_Lambda(self, node: ast.Lambda) -> None:
            for default in node.args.defaults:
                self.visit(default)
            for default in node.args.kw_defaults:
                if default is not None:
                    self.visit(default)

    probe = BindingProbe()
    for statement in module.body:
        probe.visit(statement)
    return probe.found


def _exception_type_leaf_names(exc_type: ast.expr | None) -> set[str]:
    if exc_type is None:
        return set()
    if isinstance(exc_type, ast.Name):
        return {exc_type.id}
    if isinstance(exc_type, ast.Attribute):
        return {exc_type.attr}
    if isinstance(exc_type, (ast.Tuple, ast.List)):
        names: set[str] = set()
        for elt in exc_type.elts:
            names.update(_exception_type_leaf_names(elt))
        return names
    return set()


def _import_binding_names(statement: ast.stmt) -> list[str]:
    if isinstance(statement, ast.Import):
        return [
            alias.asname or alias.name.split(".", 1)[0] for alias in statement.names
        ]
    if isinstance(statement, ast.ImportFrom):
        return [
            alias.asname or alias.name for alias in statement.names if alias.name != "*"
        ]
    return []


def _assigned_names(statement: ast.stmt) -> set[str]:
    targets = []
    if isinstance(statement, ast.Assign):
        targets = list(statement.targets)
    elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
        targets = [statement.target]
    names = set()
    while targets:
        target = targets.pop()
        if isinstance(target, ast.Name):
            names.add(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            targets.extend(target.elts)
        elif isinstance(target, ast.Starred):
            targets.append(target.value)
    return names


def _function_bound_names(nodes: list[ast.AST]) -> set[str]:
    """Names a function assigns or defines itself, in any order."""
    names = set()
    outer = set()
    for node in nodes:
        if isinstance(node, ast.Nonlocal):
            outer.update(node.names)
        elif isinstance(
            node,
            (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.MatchAs, ast.MatchStar),
        ) and node.name:
            names.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            names.add(node.rest)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
        else:
            names.update(_bound_names(node))
    return names - outer


def _binding_arms(statement: ast.stmt) -> list[tuple[list, list]]:
    if isinstance(statement, ast.If):
        return [(statement.body, statement.orelse)]
    if isinstance(statement, ast.Try):
        return [
            (statement.body + statement.orelse, handler.body)
            for handler in statement.handlers
        ]
    return []


def _scope_nodes(statements, *, skip_handlers=False):
    pending = list(statements)
    while pending:
        node = pending.pop()
        yield node
        if skip_handlers and isinstance(node, ast.ExceptHandler):
            continue
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            pending.extend(node.args.defaults)
            pending.extend(
                default for default in node.args.kw_defaults if default is not None
            )
            pending.extend(getattr(node, "decorator_list", ()))
        elif isinstance(node, ast.ClassDef):
            pending.extend(node.bases)
            pending.extend(keyword.value for keyword in node.keywords)
            pending.extend(node.decorator_list)
        else:
            pending.extend(ast.iter_child_nodes(node))


class _LocalImportTimeline(NamedTuple):
    imports: list[ast.alias]
    import_positions: list[tuple[int, int]]
    overwrites: list[tuple[int, int]]
    definite_bindings: list[tuple[tuple[int, int], bool]]
    next_uncredited: dict[int, int]

    def reaching_aliases(self, node: ast.Name):
        position = (node.lineno, node.col_offset)
        end = bisect_right(self.import_positions, position)
        if not end:
            return
        last_overwrite = bisect_right(self.overwrites, position)
        if (
            last_overwrite
            and self.overwrites[last_overwrite - 1] >= self.import_positions[end - 1]
        ):
            return
        definitive = bisect_right(self.definite_bindings, (position, True))
        start = 0
        if definitive:
            binding_position, is_import = self.definite_bindings[definitive - 1]
            start = bisect_right(self.import_positions, binding_position) - int(
                is_import
            )
        # Each alias contributes one reference from this scope. Skip aliases
        # covered by earlier loads without expanding their candidate ranges again.
        index = self._uncredited_at(start)
        while index < end:
            self.next_uncredited[index] = self._uncredited_at(index + 1)
            yield self.imports[index]
            index = self.next_uncredited[index]

    def _uncredited_at(self, index: int) -> int:
        while index in self.next_uncredited:
            successor = self.next_uncredited[index]
            next_index = self.next_uncredited.get(successor, successor)
            self.next_uncredited[index] = next_index
            index = next_index
        return index


def _reader_binding(statement, reader) -> str | None:
    if statement is reader and not reader.decorator_list:
        return reader.name
    if (
        isinstance(statement, ast.Assign)
        and statement.value is reader
        and len(statement.targets) == 1
        and isinstance(statement.targets[0], ast.Name)
    ):
        return statement.targets[0].id
    if (
        isinstance(statement, ast.AnnAssign)
        and statement.value is reader
        and isinstance(statement.target, ast.Name)
    ):
        return statement.target.id
    return None


class _ReaderUse(NamedTuple):
    position: tuple[int, int]
    only_call: bool = False


def _only_synchronous_call(reader, stmt, ref) -> bool:
    """A single direct invocation can finish before another import executes."""
    if not isinstance(reader, ast.FunctionDef):
        return False
    if not isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.Expr, ast.Return)):
        return False
    if not isinstance(stmt.value, ast.Call) or stmt.value.func is not ref:
        return False
    # A generator function runs on iteration, not at the call.
    return not any(isinstance(n, (ast.Yield, ast.YieldFrom)) for n in ast.walk(reader))


def _first_possible_read(function, reader) -> _ReaderUse:
    """A named closure can run or escape as soon as its value is referenced."""
    creation = (reader.lineno, reader.col_offset)
    for stmt in function.body:
        name = _reader_binding(stmt, reader)
        if name is None:
            continue
        loads = [
            (other, n)
            for other in function.body if other is not stmt
            for n in ast.walk(other)
            if isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Load)
        ]
        if loads:
            first, ref = loads[0]
            position = (first.lineno, first.col_offset)
            if position > creation:
                only = len(loads) == 1 and _only_synchronous_call(reader, first, ref)
                return _ReaderUse(position, only)
        break
    return _ReaderUse(creation)


def _nonlocal_written_before(function, node: ast.Name) -> bool:
    """Only a guaranteed write can replace the captured value on every path."""
    for stmt in function.body:
        if (stmt.end_lineno, stmt.end_col_offset) >= (node.lineno, node.col_offset):
            break
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            if node.id in _import_binding_names(stmt):
                return True
        elif node.id in _bound_names(stmt):
            return True
    return False


def _local_import_timelines(function_node, nodes):
    unconditional = set(function_node.body)
    imports, ordinary, definite = _index_local_imports(nodes, unconditional)
    overwrites = _index_local_overwrites(nodes, imports, unconditional, definite)
    return {
        name: _make_import_timelines(
            aliases, ordinary[name], overwrites[name], definite[name]
        )
        for name, aliases in imports.items()
    }


def _handler_import_aliases(nodes):
    return {
        alias
        for handler in nodes
        if isinstance(handler, ast.ExceptHandler)
        for node in _scope_nodes(handler.body, skip_handlers=True)
        if isinstance(node, (ast.Import, ast.ImportFrom))
        for alias in node.names
    }


def _unaliased_dotted_import(alias: ast.alias) -> bool:
    return alias.asname is None and "." in alias.name


def _index_local_imports(nodes, unconditional):
    imports = defaultdict(list)
    ordinary = defaultdict(list)
    definite = defaultdict(list)
    handler_aliases = _handler_import_aliases(nodes)
    for node in nodes:
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        for alias in node.names:
            if alias.name == "*":
                continue
            name = alias.asname or alias.name.split(".", 1)[0]
            imports[name].append(alias)
            if alias not in handler_aliases:
                ordinary[name].append(alias)
            if node in unconditional and not _unaliased_dotted_import(alias):
                definite[name].append(((alias.lineno, alias.col_offset), True))
    return imports, ordinary, definite


def _index_local_overwrites(nodes, imports, unconditional, definite):
    overwrites = defaultdict(list)
    for node in nodes:
        for name in _bound_names(node):
            if name not in imports:
                continue
            position = (node.end_lineno, node.end_col_offset)
            overwrites[name].append(position)
            if node in unconditional:
                definite[name].append((position, False))
    return overwrites


def _make_import_timelines(aliases, ordinary_aliases, overwrites, definite_bindings):
    overwrites.sort()
    definite_bindings.sort()
    all_imports = _sorted_import_timeline(aliases, overwrites, definite_bindings)
    if len(ordinary_aliases) == len(aliases):
        return all_imports, all_imports
    ordinary = _sorted_import_timeline(ordinary_aliases, overwrites, definite_bindings)
    return all_imports, ordinary


def _sorted_import_timeline(aliases, overwrites, definite_bindings):
    aliases.sort(key=lambda alias: (alias.lineno, alias.col_offset))
    return _LocalImportTimeline(
        aliases,
        [(alias.lineno, alias.col_offset) for alias in aliases],
        overwrites,
        definite_bindings,
        {},
    )


def _bound_names(node) -> set[str]:
    """Names ``node`` itself binds in the scope that holds it, at any depth of
    branches, handlers or loops."""
    names = _target_names(_binding_targets(node))
    if isinstance(node, ast.stmt):
        names |= _assigned_names(node)
    if isinstance(node, ast.ExceptHandler) and node.name:
        names.add(node.name)
    return names


_SINGLE_TARGET_BINDINGS = (
    ast.AugAssign,
    ast.For,
    ast.AsyncFor,
    ast.NamedExpr,
)


def _binding_targets(node) -> list:
    if isinstance(node, _SINGLE_TARGET_BINDINGS):
        return [node.target]
    if isinstance(node, (ast.With, ast.AsyncWith)):
        return [item.optional_vars for item in node.items if item.optional_vars]
    if isinstance(node, ast.Delete):
        return list(node.targets)
    return []


def _target_names(targets: list) -> set[str]:
    names = set()
    while targets:
        target = targets.pop()
        if isinstance(target, ast.Name):
            names.add(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            targets.extend(target.elts)
        elif isinstance(target, ast.Starred):
            targets.append(target.value)
    return names


def _arm_bindings(statements: list) -> tuple[set[str], set[str]]:
    imported = set()
    assigned = set()
    for statement in _scope_nodes(statements):
        imported.update(_import_binding_names(statement))
        assigned.update(_assigned_names(statement))
    return imported, assigned


_TRY_STMT_NODES = (ast.Try, ast.TryStar) if hasattr(ast, "TryStar") else (ast.Try,)
_IMPORT_RAISING_NODES = (ast.Import, ast.ImportFrom, ast.Call, ast.Raise)
_GENERAL_RAISING_NODES = (
    ast.Import,
    ast.ImportFrom,
    ast.Call,
    ast.Raise,
    ast.Attribute,
    ast.Subscript,
)


def _try_body_can_reach_handler(statement: ast.stmt) -> bool:
    if not isinstance(statement, _TRY_STMT_NODES):
        return False
    handler_types: set[str] = set()
    for handler in statement.handlers:
        if handler.type is None:
            return True
        handler_types.update(_exception_type_leaf_names(handler.type))
    raising_nodes = (
        _IMPORT_RAISING_NODES
        if handler_types and handler_types.issubset(IMPORT_FALLBACK_EXCEPTIONS)
        else _GENERAL_RAISING_NODES
    )
    return any(
        isinstance(child, raising_nodes) for child in _scope_nodes(statement.body)
    )


def _crossed_arm_import_names(
    statement: ast.stmt, *, include_imports: bool
) -> set[str]:
    names = set()
    allow_handler_imports = (
        not isinstance(statement, _TRY_STMT_NODES)
        or _try_body_can_reach_handler(statement)
    )
    for first, second in _binding_arms(statement):
        first_imports, first_assigns = _arm_bindings(first)
        second_imports, second_assigns = _arm_bindings(second)
        if include_imports:
            first_assigns |= first_imports
            second_assigns |= second_imports
        names |= first_imports & second_assigns
        if allow_handler_imports:
            names |= second_imports & first_assigns
    return names


def _iter_module_binding_children(statement: ast.AST):
    if isinstance(statement, _TRY_STMT_NODES) and not _try_body_can_reach_handler(
        statement
    ):
        for block in (statement.body, statement.orelse, statement.finalbody):
            yield from block
        return
    for child in ast.iter_child_nodes(statement):
        if isinstance(child, (ast.stmt, ast.ExceptHandler)):
            yield child


def _module_alternative_import_names(node: ast.Module) -> set[str]:
    """Select names for the existing reaching-state import resolver."""
    top_imports: set[str] = set()
    cond_imports: set[str] = set()
    cond_import_counts: Counter[str] = Counter()
    definitions: set[str] = set()
    assigned: set[str] = set()
    crossed: set[str] = set()
    pending: list[tuple[ast.AST, bool]] = [(stmt, False) for stmt in node.body]
    while pending:
        statement, is_nested = pending.pop()
        if isinstance(statement, (ast.Import, ast.ImportFrom)):
            names = _import_binding_names(statement)
            if is_nested:
                cond_imports.update(names)
                cond_import_counts.update(names)
            else:
                top_imports.update(names)
        elif isinstance(
            statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        ):
            definitions.add(statement.name)
        else:
            if isinstance(statement, ast.stmt):
                assigned.update(_assigned_names(statement))
                crossed.update(_crossed_arm_import_names(statement, include_imports=True))
            for child in _iter_module_binding_children(statement):
                pending.append((child, True))
    all_imports = top_imports | cond_imports
    multi_cond = {name for name, count in cond_import_counts.items() if count > 1}
    return (
        (all_imports & definitions)
        | (cond_imports & (top_imports | assigned))
        | multi_cond
        | crossed
    )


def _function_import_fallback_reads(node: ast.AST) -> set[int]:
    """Simple top-level try fallbacks with one import and no later rebinding."""
    candidates = [
        (statement, _crossed_arm_import_names(statement, include_imports=False))
        for statement in node.body
        if isinstance(statement, ast.Try)
    ]
    candidates = [(statement, names) for statement, names in candidates if names]
    if not candidates:
        return set()
    bindings = {}
    scope_nodes = list(_scope_nodes(node.body))
    for child in scope_nodes:
        names = _import_binding_names(child)
        if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
            names.append(child.id)
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.append(child.name)
        if isinstance(child, ast.ExceptHandler) and child.name:
            names.append(child.name)
        if isinstance(child, (ast.Global, ast.Nonlocal)):
            names.extend(child.names)
        if isinstance(child, (ast.MatchAs, ast.MatchStar)) and child.name:
            names.append(child.name)
        if isinstance(child, ast.MatchMapping) and child.rest:
            names.append(child.rest)
        for name in names:
            bindings.setdefault(name, []).append(child)
    excluded = {
        child.arg for child in ast.walk(node.args) if isinstance(child, ast.arg)
    }
    excluded.update(
        name
        for child in ast.walk(node)
        if isinstance(child, ast.Nonlocal)
        for name in child.names
    )
    excluded.update(
        parameter.name
        for child in ast.walk(node)
        for parameter in getattr(child, "type_params", ())
    )
    result = {}
    for statement, names in candidates:
        children = list(_scope_nodes([statement]))
        if any(
            isinstance(child, (ast.Raise, ast.Return, ast.Break, ast.Continue))
            for child in children
        ):
            continue
        for name in names - excluded:
            sites = bindings.get(name, ())
            if len(sites) != 2 or any(site not in children for site in sites):
                continue
            if (
                sum(isinstance(site, (ast.Import, ast.ImportFrom)) for site in sites)
                != 1
            ):
                continue
            result[name] = statement.end_lineno
    return {
        id(child)
        for child in scope_nodes
        if isinstance(child, ast.Name)
        and isinstance(child.ctx, ast.Load)
        and child.id in result
        and child.lineno > result[child.id]
    }


_IMPORT_EFFECT_STDLIB_MODULES = frozenset({"readline", "rlcompleter"})
_TYPE_EXPRESSION_MODULES = ("typing.", "typing_extensions.", "collections.abc.")
_GENERIC_BUILTINS = frozenset({"dict", "frozenset", "list", "set", "tuple", "type"})
_TYPE_VARIABLE_FACTORIES = frozenset(
    {
        "typing.TypeVar",
        "typing_extensions.TypeVar",
        "typing.NewType",
        "typing_extensions.NewType",
    }
)


_UNITTEST_CASE_BASES = frozenset(
    {
        "unittest.TestCase",
        "unittest.case.TestCase",
        "unittest.IsolatedAsyncioTestCase",
        "unittest.async_case.IsolatedAsyncioTestCase",
    }
)


def _class_body_bound_names(statement: ast.stmt) -> set[str]:
    """Names one class-body statement binds directly in the class namespace."""
    if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return {statement.name}
    if isinstance(statement, ast.Assign):
        return {
            target.id for target in statement.targets if isinstance(target, ast.Name)
        }
    if isinstance(statement, ast.AnnAssign) and isinstance(statement.target, ast.Name):
        return {statement.target.id}
    return set()


def _class_dict_string_ids(node: ast.ClassDef) -> set[int]:
    """ids of string constants inside dict literals of class-level statements."""
    found: set[int] = set()
    stack = [
        statement
        for statement in node.body
        if not isinstance(
            statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        )
    ]
    while stack:
        current = stack.pop()
        if isinstance(current, ast.Dict):
            for child in ast.walk(current):
                if isinstance(child, ast.Constant) and isinstance(child.value, str):
                    found.add(id(child))
            continue
        if isinstance(current, (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        stack.extend(ast.iter_child_nodes(current))
    return found


def _nested_forward_references(node: ast.expr, resolve_origin) -> list:
    """String constants inside a type expression that name types, as in
    ``Union["Parameter", None]`` or ``Callable[["Context"], None]``: forward
    references (PEP 484). ``Literal[...]`` values and the metadata after the
    first argument of ``Annotated[...]`` are values, not types."""
    references = []
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, ast.Constant):
            if current is not node and isinstance(current.value, str):
                references.append(current.value)
        elif isinstance(current, ast.Subscript):
            origin = resolve_origin(current.value)
            if origin in {"typing.Literal", "typing_extensions.Literal"}:
                continue
            stack.append(current.value)
            if (
                origin in {"typing.Annotated", "typing_extensions.Annotated"}
                and isinstance(current.slice, ast.Tuple)
                and current.slice.elts
            ):
                stack.append(current.slice.elts[0])
            else:
                stack.append(current.slice)
        elif isinstance(current, (ast.Tuple, ast.List)):
            stack.extend(current.elts)
        elif isinstance(current, ast.BinOp):
            stack.append(current.left)
            stack.append(current.right)
    return references


def _import_regions_overlap(first: tuple, second: tuple) -> bool:
    for left, right in zip(first, second):
        if left == right:
            continue
        if left[0] != right[0]:
            return True
        labels = {left[1], right[1]}
        if labels == {"if-body", "if-else"}:
            return False
        handlers = []
        for label in labels:
            if label.startswith("handler:"):
                handlers.append(label)
        if len(handlers) == 2:
            return False
        if handlers and "try-else" in labels:
            return False
        return True
    return True


class Definition:
    __slots__ = (
        "name",
        "type",
        "filename",
        "line",
        "simple_name",
        "confidence",
        "references",
        "is_exported",
        "is_private_member",
        "go_proven_unused",
        "python_rebound_at",
        "in_init",
        "binding_name",
        "node",
        "calls",
        "called_by",
        "called_by_counts",
        "closes_over",
        "return_type",
        "is_closure",
        "is_lambda",
        "is_descriptor",
        "is_dunder",
        "decorators",
        "complexity",
        "skip_reason",
        "base_classes",
        "heuristic_refs",
        "dynamic_signals",
        "framework_signals",
        "why_unused",
        "why_confidence_reduced",
        "_attr_name_ref_count",
        "_framework_decorator_ref_count",
        "_registration_decorator_inactive",
        "conditional_import",
        "suppression_code",
        "folder_role",
        "suppression_lines",
        "module_shadows_getattr",
        "confidence_factors",
        "unread_type_checking_import",
        "direct_call_owner",
        "python_local_owner",
        "python_class_owner",
        "import_scope",
        "rust_reference_facts",
        "package_namespace_uncertain",
        "decl_span",
        "exported_names",
    )

    def __init__(
        self,
        name: str,
        t: str,
        filename: Union[Path, str],
        line: int,
        node: Optional[ast.AST] = None,
    ) -> None:
        self.name = name
        self.type = t
        self.filename = filename
        self.line = line
        self.simple_name = name.split(".")[-1]
        self.confidence = 100
        self.references = 0
        self.is_exported = False
        self.is_private_member = False
        self.go_proven_unused = False
        self.python_rebound_at = None
        self.in_init = "__init__.py" in str(filename)
        self.binding_name = self.simple_name

        self.node = node
        self.python_local_owner = None
        self.python_class_owner = None
        self.import_scope = None
        self.rust_reference_facts = None
        self.package_namespace_uncertain = False
        self.decl_span = None
        self.exported_names = set()
        self.calls = set()
        self.called_by = set()
        self.called_by_counts: dict[str, int] = {}
        self.closes_over = set()
        self.return_type = None
        self.is_closure = False
        self.is_lambda = False
        self.is_descriptor = False
        self.is_dunder = False
        self.decorators = []
        self.complexity = 1
        self.base_classes = []
        self.heuristic_refs = {}
        self.dynamic_signals = []
        self.framework_signals = []
        self.why_unused = []
        self.why_confidence_reduced = []
        self._attr_name_ref_count = 0
        self._framework_decorator_ref_count = 0
        self._registration_decorator_inactive = False
        self.conditional_import = False
        self.suppression_code = None
        self.folder_role = None
        self.suppression_lines = {line}
        self.module_shadows_getattr = False
        # Evidence that lowers a dead-code candidate's confidence without
        # making it uncertain (see skylos/deadcode/confidence.py).
        self.confidence_factors = []
        self.unread_type_checking_import = False
        self.direct_call_owner = False

    def to_dict(self) -> dict[str, Any]:
        if self.type == "method" and "." in self.name:
            parts = self.name.split(".")
            if len(parts) >= 3:
                output_name = ".".join(parts[-2:])
            else:
                output_name = self.name
        else:
            output_name = self.simple_name

        result = {
            "name": output_name,
            "full_name": self.name,
            "simple_name": self.simple_name,
            "type": self.type,
            "file": str(self.filename),
            "basename": Path(self.filename).name,
            "line": self.line,
            "confidence": self.confidence,
            "references": self.references,
        }

        if self.python_rebound_at is not None:
            result["replaced_at_line"] = self.python_rebound_at
        if self.calls:
            result["calls"] = list(self.calls)
        if self.called_by:
            result["called_by"] = list(self.called_by)
        if self.closes_over:
            result["closes_over"] = list(self.closes_over)
        if self.return_type:
            result["return_type"] = self.return_type
        if self.is_lambda:
            result["is_lambda"] = True
        if self.is_closure:
            result["is_closure"] = True
        if self.is_descriptor:
            result["is_descriptor"] = True
        if self.decorators:
            result["decorators"] = self.decorators
        if self.heuristic_refs:
            result["heuristic_refs"] = dict(self.heuristic_refs)
        if self.dynamic_signals:
            result["dynamic_signals"] = list(self.dynamic_signals)
        if self.framework_signals:
            result["framework_signals"] = list(self.framework_signals)
        if self.why_unused:
            result["why_unused"] = list(self.why_unused)
        if self.why_confidence_reduced:
            result["why_confidence_reduced"] = list(self.why_confidence_reduced)
        if self.confidence_factors:
            result["confidence_factors"] = list(self.confidence_factors)
        if self.conditional_import:
            result["conditional_import"] = True
        if self.is_exported:
            result["is_exported"] = True

        return result


_AST_TOKEN_TYPES = (
    ast.expr_context,
    ast.operator,
    ast.unaryop,
    ast.cmpop,
    ast.boolop,
)


class Visitor(ast.NodeVisitor):
    _visit_dispatch: dict[type, Any] = {}
    _is_base_visitor: bool = True

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        cls._visit_dispatch = {}
        cls._is_base_visitor = False

    def __init__(self, mod: str, file: Union[Path, str]) -> None:
        self.mod = mod
        self.file = file
        self._is_type_stub = Path(file).suffix.lower() == ".pyi"
        self._is_package_initializer = Path(file).name == "__init__.py"
        self._stub_binding_lines: dict[str, int] = {}
        self.defs = []
        self._defs_by_name: dict[str, list[Definition]] = {}
        self._source: str | None = None
        self.refs = []
        self.cls = None
        self.alias = {}
        self._alias_binding_lines: dict[str, int] = {}
        self._binding_scope_owner = None
        self._binding_class_owner = None
        self._package_namespace_provider = False
        self.dyn = set()
        self.exports = set()
        self.has_explicit_all = False
        self.current_function_scope = []
        self.current_function_params = []
        self.local_var_maps = []
        self._skipped_local_defs: set[str] = set()
        self._local_import_maps = []
        self._local_dotted_imports: list[dict[str, tuple[str, str]]] = []
        self._dotted_root_loads: dict[int, tuple[str, str, str | None, int]] = {}
        self._module_dotted_roots: dict[str, str] = {}
        self._module_direct_bindings: set[str] = set()
        self._global_names: set[str] = set()
        self._global_import_targets: dict[str, set[str]] = defaultdict(set)
        self._dotted_import_targets: set[str] = set()
        self._direct_module_imports: set[str] = set()
        self._filtered_reflection_owners: set[str] = set()
        self._local_import_timelines = []
        self._closure_import_targets: dict[ast.Name, str] = {}
        self._function_scope_nodes: list[list[ast.AST]] = []
        self._function_bound_names: list[set[str]] = []
        # Per function: ``nonlocal`` name -> index of the function importing it.
        self._nonlocal_import_owners: list[dict[str, int]] = []
        self._local_import_fallback_reads = []
        self._local_import_collisions = set()
        self.in_cst_class = 0
        self.local_type_maps = []
        self._dataclass_stack = []
        self.dataclass_fields = set()
        self.first_read_lineno = {}
        self.instance_attr_types = {}
        self.local_constants = []
        self.pattern_tracker = pattern_tracker
        self._param_stack = []
        self._typed_dict_stack = []
        # Function depth at which each enclosing class body is visited.
        self._class_body_depths: list[int] = []
        self._class_bindings: list[dict[str, str]] = []
        self._shadowed_module_aliases = {}
        self._alternative_import_names: set[str] = set()
        self._lazy_modules: dict[ast.AST, frozenset[str]] = {}
        self._module_import_bindings: dict[str, set[str]] = {}
        self._module_import_loads: list[tuple[str, str, int, tuple]] = []
        self._module_binding_path: list = []
        self._module_import_regions: dict[tuple, dict] = {}
        self._module_callable_bindings: dict[str, str] = {}
        self._in_protocol_class = False
        self.protocol_classes = set()
        self.protocol_class_decls: set[tuple[str, int]] = set()
        self._typing_protocol_bases: set[int] = set()
        self._in_overload = False
        self._in_abstractmethod = False
        self.namedtuple_classes = set()
        self.enum_classes = set()
        self.attrs_classes = set()
        self.orm_model_classes = set()
        # Class attributes the ORM's declarative machinery reads
        # (``owner = Relationship(back_populates="items")``).
        self.orm_declarative_fields = set()
        self._class_base_simple_names: dict[str, tuple[str, ...]] = {}
        self.type_alias_names = set()
        self.dynamic_local_functions = set()
        self.all_exports = set()
        self.abc_classes = set()
        self.abstract_methods = {}
        self.abc_implementers = {}
        self.protocol_implementers = {}
        self.protocol_method_names = {}
        self.top_level_refs = set()
        self.param_method_refs = defaultdict(list)
        self.call_arg_types = defaultdict(list)

        self.call_graph = defaultdict(set)
        self.reverse_call_graph = defaultdict(set)
        self._reverse_call_counts: dict[str, Counter[str]] = defaultdict(Counter)

        self._current_function_qname = None

        self._nonlocal_names = set()
        self._free_vars = defaultdict(set)
        self._lambda_counter = 0
        self._lambda_scope_stack: list[set[str]] = []
        self._lambda_walrus_stack: list[set[str]] = []
        self._deferred_expressions: list[ast.Lambda | ast.GeneratorExp] = []
        self._deferred_positions: dict[ast.AST, _ReaderUse] = {}
        self._function_qnames: list[str] = []
        self._comprehension_scope_stack = []
        self._type_parameter_scope_stack = []
        # Functions below this index are outside the type parameter's scope.
        self._type_parameter_import_floors: list[int] = []
        self.inferred_types = {}
        self.metaclass_classes = set()
        self.descriptor_classes = set()
        self._string_ref_patterns = []
        self._deferred_global_loads = []
        self._explicit_global_loads: list[tuple[str, str | None, int]] = []
        self._complexity_stack = [0]
        self.class_bases = {}
        self._private_method_keys: dict[str, dict[str, str]] = {}
        self._mro_cache = {}
        self.slotted_classes = set()
        self.property_chains = defaultdict(dict)
        self.version_conditional_lines = set()
        self._used_attr_names = set()
        self._used_attr_names_with_context = set()
        self._attr_receivers = set()
        self._attribute_writes: set[str] = set()
        self._module_object_refs = set()
        self._star_import_sources = set()
        self._module_name_strings = set()
        self._dynamic_module_access = False
        self._nested_class_names = set()
        self._conditional_import_targets = set()
        self.local_registration_decorators = set()
        self._class_table_constants: set[int] = set()
        self._type_checking_function_ids: set[int] = set()
        self._module_shadows_getattr = False
        # Computed attribute names bound to variables, per enclosing function:
        # (function qname, variable) -> wildcard pattern.
        self._name_patterns: dict[tuple[str, str], str] = {}
        # String constants that reflection filters may name indirectly.
        self._module_str_constants: dict[str, str] = {}
        self._class_str_constants: dict[tuple[str, str], str] = {}
        # Reflection over attribute names, resolved in finalize() so members
        # defined after the reflecting method are covered too.
        self._pending_member_signals: list[tuple[str, str]] = []
        self._pending_class_reflections: list[tuple[str, list, str]] = []
        self._pending_module_reflections: list[tuple[str, object, list, set]] = []
        self._filtered_reflection_calls: set[int] = set()
        self._function_node_stack: list = []
        # Return annotations of module-level functions (for the element type
        # a loop over their result yields), and the declared class of typed
        # local names: (function qname, variable) -> class qname.
        self._iterable_return_annotations: dict[str, ast.expr] = {}
        self._receiver_types: dict[tuple[str, str], str] = {}
        self._module_wrapper_names: set[str] = set()

    def add_def(
        self, name: str, t: str, line: int, node: Optional[ast.AST] = None, **extra: Any
    ) -> None:
        local_owner = None
        class_owner = None
        if (
            t == "variable"
            and self._binding_class_owner is not None
            and name.startswith(self._binding_class_owner[0] + ".")
            and name.rsplit(".", 1)[-1] not in self._nonlocal_names
        ):
            class_owner = self._binding_class_owner
        if (
            self._is_package_initializer
            and t == "variable"
            and self._binding_scope_owner
            and name == f"{self._binding_scope_owner}.{name.rsplit('.', 1)[-1]}"
        ):
            local_owner = self._binding_scope_owner
        # Omit declaration candidates rather than adding synthetic references:
        # .py and .pyi siblings share qualified names in the merged symbol map.
        if (
            self._is_type_stub
            and not self.current_function_scope
            and t in {"class", "function", "method"}
            and node is not None
            and _is_stub_declaration(node)
        ):
            self._stub_binding_lines[name] = line
            return
        import_scope = (
            self._current_function_qname
            if (
                t == "import"
                and self.current_function_scope
                and extra.get("binding_name") not in self._global_names
            )
            else None
        )
        found = False
        for d in self._defs_by_name.get(name, ()):
            if t == "import" and d.type == "import":
                if d.import_scope != import_scope:
                    if import_scope is not None:
                        self._local_import_collisions.add((d.line, d.simple_name))
                    continue
            found = True
            if d.python_local_owner != local_owner:
                d.python_local_owner = None
            if d.python_class_owner != class_owner:
                d.python_class_owner = None
            if node is not None:
                d.node = node
            for k, v in extra.items():
                if hasattr(d, k):
                    if k == "suppression_lines":
                        d.suppression_lines.update(v)
                    else:
                        setattr(d, k, v)
            if t == "import" and name in self._conditional_import_targets:
                d.conditional_import = True
            d.suppression_lines.add(line)
            break
        if not found:
            defn = Definition(name, t, self.file, line, node=node)
            defn.python_local_owner = local_owner
            defn.python_class_owner = class_owner
            defn.import_scope = import_scope
            for k, v in extra.items():
                if hasattr(defn, k):
                    setattr(defn, k, v)
            if t == "import" and name in self._conditional_import_targets:
                defn.conditional_import = True
            self.defs.append(defn)
            self._defs_by_name.setdefault(name, []).append(defn)

            if defn.simple_name.startswith("__") and defn.simple_name.endswith("__"):
                defn.is_dunder = True
                if defn.simple_name in IMPLICIT_DUNDERS:
                    defn.references += 1
        self._skipped_local_defs.discard(name)

    def add_ref(self, name: str) -> None:
        self.refs.append((sys.intern(str(name)), self.file))

        if self._current_function_qname:
            self.call_graph[self._current_function_qname].add(name)
            self.reverse_call_graph[name].add(self._current_function_qname)
            self._reverse_call_counts[name][self._current_function_qname] += 1

    def visit_Module(self, node: ast.Module) -> None:
        from skylos.rules.quality._protocols import type_checking_function_ids
        from skylos.visitors.typing_protocols import typing_protocol_bases

        source = self._source
        if source is None or "Protocol" in source:
            self._typing_protocol_bases = typing_protocol_bases(node, self.file)
        else:
            self._typing_protocol_bases = set()

        namespace_modules = {"inspect", "sys", "builtins"}
        self._package_namespace_provider = self._is_package_initializer and any(
            isinstance(child, ast.Import)
            and any(
                alias.name.split(".", 1)[0] in namespace_modules
                for alias in child.names
            )
            or isinstance(child, ast.ImportFrom)
            and not child.level
            and (child.module or "").split(".", 1)[0] in namespace_modules
            for child in ast.walk(node)
        )
        self.local_registration_decorators.update(
            collect_local_registration_decorators(node)
        )
        if source is None or "TYPE_CHECKING" in source:
            self._type_checking_function_ids = type_checking_function_ids(node)
        else:
            self._type_checking_function_ids = set()
        self._module_shadows_getattr = _module_binds_name(node, "getattr")
        self._alternative_import_names = _module_alternative_import_names(node)
        self._lazy_modules = lazy_module_settings(node)
        self._module_wrapper_names = _module_wrapper_names(node)
        self._index_private_methods(node)
        for stmt in node.body:
            if (
                isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef))
                and stmt.returns
            ):
                qname = f"{self.mod}.{stmt.name}" if self.mod else stmt.name
                self._iterable_return_annotations[qname] = stmt.returns
        for stmt in node.body:
            self.visit(stmt)
        # Namespace providers can inspect or forward a local frame. Keep the
        # previous implicit-export protection where that source capability exists.
        for definition in self.defs:
            definition.package_namespace_uncertain = (
                definition.python_local_owner is not None
                and self._package_namespace_provider
            )
        self._finalize_dunder_all_exports(node.body)
        self._resolve_deferred_global_loads()
        self._resolve_module_import_loads(self._module_import_bindings)
        self._credit_lazy_module_attributes(node)
        self._credit_dotted_root_loads()
        self._credit_global_imports(node)
        self._credit_outer_type_imports(node)

    def _credit_global_imports(self, node: ast.Module) -> None:
        if not self._global_import_targets:
            return
        from skylos.deadcode.type_checking_imports import module_import_reads

        reads = module_import_reads(node, set(self._global_import_targets))
        for name in reads:
            for target in self._global_import_targets[name]:
                self.add_ref(target)

    def _credit_outer_type_imports(self, node: ast.Module) -> None:
        if not self._local_import_collisions:
            return
        from skylos.deadcode.type_checking_imports import type_checking_import_bindings

        bindings = type_checking_import_bindings(node)
        for definition in self.defs:
            if definition.type != "import" or definition.import_scope is not None:
                continue
            key = (definition.line, definition.simple_name)
            if key not in self._local_import_collisions or key not in bindings:
                continue
            binding = bindings[key]
            if binding["read"]:
                self.add_ref(definition.name)
                continue
            definition.unread_type_checking_import = True
            definition.binding_name = binding["binding_name"]
            definition.is_exported |= binding["is_exported"]
            definition.suppression_lines = binding["suppression_lines"]
            definition.why_unused.append(
                "No reads of this module-level TYPE_CHECKING import binding; "
                "function-local imports are separate bindings."
            )

    def _copy_module_import_bindings(self) -> dict[str, set[str]]:
        copied = {}
        for name, targets in self._module_import_bindings.items():
            copied[name] = set(targets)
        return copied

    def _merge_module_import_bindings(self, states: list[dict]) -> None:
        if not states:
            return
        merged = {}
        for state in states:
            for name, targets in state.items():
                merged.setdefault(name, set()).update(targets)
        self._module_import_bindings = merged

    def _note_module_import_binding(self, name: str, target: str | None) -> None:
        if self.current_function_scope or self.cls:
            return
        self._module_callable_bindings.pop(self.qual(name), None)
        if name not in self._alternative_import_names:
            return
        targets = set()
        if target:
            targets.add(target)
        self._module_import_bindings[name] = targets
        path = tuple(self._module_binding_path)
        for region, bindings in self._module_import_regions.items():
            if not _import_regions_overlap(path, region):
                continue
            if region[: len(path)] == path:
                bindings[name] = set(targets)
            elif target:
                bindings.setdefault(name, set()).add(target)

    @contextmanager
    def _module_import_region(self, node: ast.AST, label: str):
        if (
            not self._alternative_import_names
            or self.current_function_scope
            or self.cls
        ):
            yield
            return
        self._module_binding_path.append((id(node), label))
        try:
            yield
        finally:
            path = tuple(self._module_binding_path)
            self._module_import_regions[path] = self._copy_module_import_bindings()
            self._module_binding_path.pop()

    def _forget_module_import_target(self, target: ast.expr) -> None:
        pending = [target]
        while pending:
            current = pending.pop()
            if isinstance(current, ast.Name):
                self._note_module_import_binding(current.id, None)
            elif isinstance(current, (ast.Tuple, ast.List)):
                pending.extend(current.elts)
            elif isinstance(current, ast.Starred):
                pending.append(current.value)

    def _resolve_module_import_loads(
        self, bindings: dict, owner: str | None = None
    ) -> None:
        for name, read_owner, lineno, path in self._module_import_loads:
            if owner is not None and read_owner != owner:
                continue
            targets = set(bindings.get(name, ()))
            if path in self._module_import_regions:
                targets.intersection_update(
                    self._module_import_regions[path].get(name, ())
                )
            for target in targets:
                self.first_read_lineno.setdefault(target, lineno)
                self.refs.append((sys.intern(str(target)), self.file))
                if read_owner:
                    self.call_graph[read_owner].add(target)
                    self.reverse_call_graph[target].add(read_owner)
                    self._reverse_call_counts[target][read_owner] += 1

    def _credit_module_call_imports(self, callee: str) -> None:
        if not self._module_import_loads:
            return
        pending = [callee]
        visited = set()
        while pending:
            owner = pending.pop()
            owner = self._module_callable_bindings.get(owner, owner)
            if owner in visited:
                continue
            visited.add(owner)
            if not self._has_def_name(owner):
                class_name, separator, method = owner.rpartition(".")
                if separator and class_name in self.class_bases:
                    for base in self._module_import_class_mro(class_name)[1:]:
                        candidate = f"{base}.{method}"
                        if self._has_def_name(candidate):
                            pending.append(candidate)
                            break
            self._resolve_module_import_loads(self._module_import_bindings, owner)
            pending.extend(self.call_graph.get(owner, ()))

    def _has_def_name(self, name: str) -> bool:
        names = getattr(self, "_def_names_index", None)
        synced = getattr(self, "_def_names_synced", 0)
        current_len = len(self.defs)
        if names is None or current_len < synced:
            names = {d.name for d in self.defs}
            self._def_names_index = names
            self._def_names_synced = current_len
        elif current_len > synced:
            for d in self.defs[synced:]:
                names.add(d.name)
            self._def_names_synced = current_len
        return name in names

    def _module_import_class_mro(self, name: str, visiting=()) -> list[str]:
        from skylos.deadcode.signature_contracts import _merge_c3_mro

        if name in visiting or name not in self.class_bases:
            return []
        memo = getattr(self, "_mro_memo", None)
        if memo is None:
            memo = {}
            self._mro_memo = memo
        if not visiting and name in memo:
            return memo[name]
        parents = self.class_bases[name]
        sequences = []
        for parent in parents:
            order = self._module_import_class_mro(parent, (*visiting, name))
            if not order:
                return []
            sequences.append(order)
        sequences.append(list(parents))
        merged = _merge_c3_mro(sequences)
        if merged is None:
            return []
        result = [name, *merged]
        if not visiting:
            memo[name] = result
        return result

    def _credit_lazy_module_attributes(self, node: ast.Module) -> None:
        from skylos.deadcode.python_proofs import proven_lazy_exports

        exports = proven_lazy_exports(node, str(self.file))
        for name, target in exports.items():
            if self.alias.get(name) == target:
                self.add_ref(target)

    def _record_explicit_global(self, node: ast.Name) -> None:
        # Resolve the import after function-local aliases are gone.
        name = f"{self.mod}.{node.id}" if self.mod else node.id
        self.first_read_lineno.setdefault(name, node.lineno)
        self.add_ref(name)
        self._explicit_global_loads.append(
            (node.id, self._current_function_qname, node.lineno)
        )

    def _resolve_deferred_global_loads(self) -> None:
        if self._explicit_global_loads:
            # A second module import can run after the code reading the global.
            imports = Counter(
                d.binding_name
                for d in self.defs
                if d.type == "import" and d.import_scope is None
            )
            self._deferred_global_loads.extend(
                load
                for load in self._explicit_global_loads
                if imports[load[0]] == 1
                and load[0] not in self._global_import_targets
                and load[0] not in self._shadowed_module_aliases
            )
            self._explicit_global_loads.clear()
        for name, owner, lineno in self._deferred_global_loads:
            target = self.alias.get(name)
            if target is None:
                continue
            local_name = name
            if self.mod:
                local_name = f"{self.mod}.{name}"
            shadowed_locally = self.qual(name) != target or self._has_def_name(local_name)
            if shadowed_locally and name not in self._shadowed_module_aliases:
                continue
            self.first_read_lineno.setdefault(target, lineno)
            self.refs.append((sys.intern(str(target)), self.file))
            if owner:
                self.call_graph[owner].add(target)
                self.reverse_call_graph[target].add(owner)
                self._reverse_call_counts[target][owner] += 1
        self._deferred_global_loads = []

    def qual(self, name: str) -> str:
        if name in self.alias:
            local_name = f"{self.mod}.{name}" if self.mod else name
            if local_name in self._stub_binding_lines or self._has_def_name(local_name):
                return local_name
            return self.alias[name]

        if name in PYTHON_BUILTINS:
            if self.mod:
                mod_candidate = f"{self.mod}.{name}"
            else:
                mod_candidate = name
            if self._has_def_name(mod_candidate):
                return mod_candidate

        if self.mod:
            return f"{self.mod}.{name}"
        else:
            return name

    def _import_targets_from_stmt(self, node: ast.stmt) -> list[str]:
        targets: list[str] = []

        if isinstance(node, ast.Import):
            return [alias.name for alias in node.names]

        if isinstance(node, ast.ImportFrom):
            module = node.module or ""
            for alias in node.names:
                if alias.name == "*":
                    continue
                targets.append(f"{module}.{alias.name}" if module else alias.name)
            return targets

        return targets

    def _note_local_import_binding(
        self, alias_name: str, target: str, alias: ast.alias
    ) -> None:
        if not self.current_function_scope or not self._local_import_maps:
            return
        scope = self._current_function_qname or ""
        self._local_import_maps[-1].setdefault(alias_name, {})[alias] = (target, scope)

    def _add_local_import_ref(self, scope_qname: str, target: str) -> None:
        if scope_qname:
            scoped = sys.intern(f"{scope_qname}::import::{target}")
            self.refs.append((scoped, self.file))
            if self._current_function_qname:
                self.call_graph[self._current_function_qname].add(target)
        else:
            self.add_ref(target)

    def _remember_dotted_root_load(self, node: ast.Name, scope: str, target: str) -> None:
        self._dotted_root_loads[id(node)] = (
            scope, target, self._current_function_qname, node.lineno,
        )

    def _remember_module_dotted_root_load(self, node: ast.Name, qualified: str) -> None:
        if qualified != node.id or node.id in self._module_direct_bindings:
            return
        target = self._module_dotted_roots.get(node.id)
        if target:
            self._remember_dotted_root_load(node, "", target)

    def _credit_dotted_attribute(self, node: ast.Attribute, dotted: str) -> bool:
        for scope_map in reversed(self._local_dotted_imports):
            binding = scope_map.get(dotted)
            if binding is not None:
                scope, target = binding
                self._add_local_import_ref(scope, target)
                self._discard_dotted_root_load(node, scope)
                return True
        if dotted in self._dotted_import_targets:
            self.add_ref(dotted)
            self._discard_dotted_root_load(node, "")
            return True
        return False

    def _discard_dotted_root_load(self, node: ast.Attribute, scope: str) -> None:
        root = node.value
        while isinstance(root, ast.Attribute):
            root = root.value
        read = self._dotted_root_loads.get(id(root))
        if read is not None and read[0] == scope:
            del self._dotted_root_loads[id(root)]

    def _credit_dotted_root_loads(self) -> None:
        for scope, target, reader, line in self._dotted_root_loads.values():
            self.first_read_lineno.setdefault(target, line)
            self._add_local_import_ref(scope, target)
            if reader:
                self.call_graph[reader].add(target)
                self.reverse_call_graph[target].add(reader)
                self._reverse_call_counts[target][reader] += 1
        self._dotted_root_loads.clear()

    def _credit_local_import_read(self, node: ast.Name, *, floor: int = 0) -> bool:
        if not self.current_function_scope:
            return False
        for index in range(len(self._local_import_maps) - 1, floor - 1, -1):
            if self._import_scope_is_hidden(node.id, index):
                return False
            if self._local_import_maps[index].get(node.id):
                self._credit_rebinding_import_read(node, index, include_handlers=True)
                return True
            binding = self._local_dotted_imports[index].get(node.id)
            if binding is not None:
                self._remember_dotted_root_load(node, *binding)
                return True
            if node.id in self._function_bound_names[index]:
                if index < len(self._local_import_maps) - 1:
                    self._credit_enclosing_variable(node, index)
                    return True
                return False
        return False

    def _import_scope_is_hidden(self, name: str, index: int) -> bool:
        """Whether a scope nested in function ``index`` binds ``name`` itself."""
        if any(name in names for names in self._lambda_walrus_stack):
            return True
        return any(
            index < floor and name in names
            for names, floor in zip(
                self._type_parameter_scope_stack, self._type_parameter_import_floors
            )
        )

    def _nonlocal_import_owner(self, name: str) -> int | None:
        for index in range(len(self._local_import_maps) - 2, -1, -1):
            owner = self._nonlocal_import_owners[index].get(name)
            if owner is not None:
                return owner
            if self._local_import_maps[index].get(name):
                return index
            if name in self._function_bound_names[index]:
                return None
        return None

    def _credit_parameter_import_read(self, node: ast.Name) -> None:
        if not self._local_import_maps:
            return
        self._credit_rebinding_import_read(node, len(self._local_import_maps) - 1)

    def _credit_enclosing_variable(self, node: ast.Name, index: int) -> None:
        name = f"{self._function_qnames[index]}.{node.id}"
        self.first_read_lineno.setdefault(name, node.lineno)
        self.add_ref(name)

    def _import_timeline(self, index, name, include_handlers=True):
        timelines = self._local_import_timelines[index]
        if timelines is None:
            timelines = _local_import_timelines(
                self._function_node_stack[index], self._function_scope_nodes[index]
            )
            self._local_import_timelines[index] = timelines
        pair = timelines.get(name)
        if pair is None:
            return None
        return pair[0] if include_handlers else pair[1]

    def _deferred_import_targets(self, node, index, bindings):
        if index < len(self._function_node_stack) - 1:
            reader = self._function_node_stack[index + 1]
        else:
            reader = self._deferred_expressions[0]
        if reader not in self._deferred_positions:
            self._deferred_positions[reader] = _first_possible_read(
                self._function_node_stack[index], reader
            )
        use = self._deferred_positions[reader]
        timeline = self._import_timeline(index, node.id)
        if timeline is None:
            return list(bindings.values())
        # A definite write before the reader can run kills older bindings.
        before = bisect_right(timeline.definite_bindings, (use.position, True))
        last = timeline.definite_bindings[before - 1][0] if before else (0, 0)
        # A returned callback, nested reader or generator can execute later.
        only_call = (
            use.only_call
            and index == len(self._function_node_stack) - 2
            and not self._deferred_expressions
        )
        if any(
            position >= last and (not only_call or position <= use.position)
            for position in timeline.overwrites
        ):
            self._credit_enclosing_variable(node, index)
        return [
            target
            for alias, target in bindings.items()
            if (alias.lineno, alias.col_offset) >= last
            and (not only_call or (alias.lineno, alias.col_offset) <= use.position)
        ]

    def _credit_rebinding_import_read(
        self, node: ast.Name, index: int, *, include_handlers: bool = False
    ) -> None:
        if self._import_scope_is_hidden(node.id, index):
            return
        owner = self._nonlocal_import_owners[index].get(node.id)
        if owner is not None and not _nonlocal_written_before(
            self._function_node_stack[index], node
        ):
            self._credit_rebinding_import_read(node, owner)
        bindings = self._local_import_maps[index].get(node.id)
        if not bindings:
            return
        if index < len(self._local_import_maps) - 1 or self._deferred_expressions:
            targets = self._deferred_import_targets(node, index, bindings)
            self._credit_import_targets(targets, node.lineno)
            if len(targets) == 1:
                self._closure_import_targets[node] = targets[0][0]
            return
        timeline = self._import_timeline(index, node.id, include_handlers)
        if timeline is not None:
            self._credit_import_targets(
                (bindings[a] for a in timeline.reaching_aliases(node) if a in bindings),
                node.lineno,
            )

    def _credit_fallback_import_read(self, node: ast.Name, index: int) -> None:
        if index >= len(self._local_import_fallback_reads):
            return
        if id(node) not in self._local_import_fallback_reads[index]:
            return
        bindings = self._local_import_maps[index].get(node.id, {})
        self._credit_import_targets(bindings.values(), node.lineno)

    def _credit_import_targets(self, targets, lineno: int) -> None:
        for target, scope in targets:
            self.first_read_lineno.setdefault(target, lineno)
            self._add_local_import_ref(scope, target)

    def _credit_rebinding_reads(self, node: ast.Assign) -> None:
        if not self.current_function_scope:
            return
        names = {t.id for t in node.targets if isinstance(t, ast.Name)}
        if not names:
            return
        for sub in ast.walk(node.value):
            if (
                isinstance(sub, ast.Name)
                and isinstance(sub.ctx, ast.Load)
                and sub.id in names
            ):
                self.visit_Name(sub)

    def _track_import_binding(
        self, name: str, target: str, alias: ast.alias, *, dotted: bool = False
    ) -> None:
        if name in self._global_names:
            self._global_import_targets[name].add(target)
        elif self.current_function_scope and dotted:
            bindings = self._local_dotted_imports[-1]
            binding = (self._current_function_qname or "", target)
            bindings[target] = binding
            bindings.setdefault(name, binding)
        elif self.current_function_scope:
            self._note_local_import_binding(name, target, alias)
        elif dotted:
            self._dotted_import_targets.add(target)
            if self.cls is None:
                self._module_dotted_roots.setdefault(name, target)
        elif self.cls is None:
            self._module_direct_bindings.add(name)

    def _predeclare_local_imports(self, nodes: list[ast.AST]) -> None:
        """Record a function's imports before its body is walked.

        A nested function reads them when it is called, so it may be written
        above the import it uses.
        """
        global_names = {
            name for n in nodes if isinstance(n, ast.Global) for name in n.names
        }
        for node in nodes:
            if not isinstance(node, (ast.Import, ast.ImportFrom)):
                continue
            base = ""
            if isinstance(node, ast.ImportFrom):
                base = self._resolve_import_from_base(node, record_direct=False)
            for alias, name in zip(node.names, _import_binding_names(node)):
                if name in global_names:
                    continue
                target = f"{base}.{alias.name}" if base else alias.name
                dotted = isinstance(node, ast.Import) and _unaliased_dotted_import(
                    alias
                )
                self._track_import_binding(name, target, alias, dotted=dotted)
                if dotted:
                    # Lets ``a.b.c`` above the import resolve to ``a.b``.
                    self.alias[name] = name

    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            full = a.name
            parts = full.split(".")
            for index in range(1, len(parts) + 1):
                prefix = ".".join(parts[:index])
                self._module_object_refs.add(prefix)
                self._direct_module_imports.add(prefix)
            alias_name = a.asname or parts[0]
            dotted = _unaliased_dotted_import(a)
            alias_target = parts[0] if dotted else full
            line = getattr(a, "lineno", node.lineno)
            self._track_import_binding(alias_name, full, a, dotted=dotted)
            self.alias[alias_name] = alias_target
            self._alias_binding_lines[alias_name] = line
            self._note_module_import_binding(alias_name, full)
            self.add_def(
                full,
                "import",
                line,
                binding_name=alias_name,
                is_exported=a.asname == a.name if a.asname else False,
                suppression_lines={
                    line,
                    node.lineno,
                    getattr(node, "end_lineno", line),
                },
            )
            if full in _IMPORT_EFFECT_STDLIB_MODULES and not is_lazy_import(
                node, full, self._lazy_modules
            ):
                scope = self._current_function_qname
                if alias_name in self._global_names:
                    scope = None
                self._add_local_import_ref(scope or "", full)

    def _record_direct_module_prefixes(self, module_name: str) -> None:
        if not module_name:
            return
        parts = module_name.split(".")
        for index in range(1, len(parts) + 1):
            self._direct_module_imports.add(".".join(parts[:index]))

    def _current_package_parts(self) -> list[str]:
        mod_str = self.mod or ""
        if not mod_str:
            return []
        if Path(str(self.file)).name == "__init__.py" or "." not in mod_str:
            return mod_str.split(".")
        return mod_str.rsplit(".", 1)[0].split(".")

    def _resolve_import_from_base(
        self, node: ast.ImportFrom, *, record_direct: bool = True
    ) -> str:
        module = node.module or ""
        if node.level and node.level > 0:
            parts = self._current_package_parts()
            up = node.level - 1
            base = "" if up > len(parts) else ".".join(parts[: len(parts) - up])
            return f"{base}.{module}" if (base and module) else (base or module)
        if record_direct:
            self._record_direct_module_prefixes(module)
        return module

    def _add_unreachable_import_alias(
        self, stmt: ast.stmt, full: str, alias_name: str, alias: ast.alias
    ) -> None:
        line = getattr(alias, "lineno", stmt.lineno)
        self.add_def(
            full,
            "import",
            line,
            binding_name=alias_name,
            is_exported=alias.asname == alias.name if alias.asname else False,
            suppression_lines={
                line,
                stmt.lineno,
                getattr(stmt, "end_lineno", line),
            },
        )

    def _record_unreachable_import_stmt(self, stmt: ast.Import | ast.ImportFrom) -> None:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                alias_name = alias.asname or alias.name.split(".", 1)[0]
                self._add_unreachable_import_alias(stmt, alias.name, alias_name, alias)
            return
        base = self._resolve_import_from_base(stmt, record_direct=False)
        for alias in stmt.names:
            if alias.name == "*":
                continue
            full = f"{base}.{alias.name}" if base else alias.name
            self._add_unreachable_import_alias(
                stmt, full, alias.asname or alias.name, alias
            )

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module
        base = self._resolve_import_from_base(node, record_direct=True)

        for a in node.names:
            if a.name == "*":
                root = (base.split(".")[0] if base else "") or (
                    module.split(".")[0] if module else ""
                )
                self.dyn.add(root)
                if base:
                    self._star_import_sources.add(base)
                continue
            if base:
                self._module_object_refs.add(f"{base}.{a.name}")

            if a.asname:
                alias_name = a.asname
            else:
                alias_name = a.name

            if base:
                full = f"{base}.{a.name}"
            else:
                full = a.name

            line = getattr(a, "lineno", node.lineno)
            self._track_import_binding(alias_name, full, a)
            self.alias[alias_name] = full
            self._alias_binding_lines[alias_name] = line
            self._note_module_import_binding(alias_name, full)
            self.add_def(
                full,
                "import",
                line,
                binding_name=alias_name,
                is_exported=a.asname == a.name if a.asname else False,
                suppression_lines={
                    line,
                    node.lineno,
                    getattr(node, "end_lineno", line),
                },
            )

    def _record_unreachable_import_defs(self, stmts: list[ast.stmt]) -> None:
        stack: list[ast.AST] = list(reversed(stmts))
        while stack:
            stmt = stack.pop()
            if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                self._record_unreachable_import_stmt(stmt)
            elif not isinstance(
                stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
            ):
                children = [
                    child
                    for child in ast.iter_child_nodes(stmt)
                    if isinstance(child, (ast.stmt, ast.ExceptHandler))
                ]
                stack.extend(reversed(children))

    def _eval_static_bool(self, node: ast.AST) -> Optional[bool]:
        if evaluate_static_condition is not _DEFAULT_EVALUATE_STATIC_CONDITION:
            raw = evaluate_static_condition(node, file_path=self.file)
            return None if raw is None else bool(raw)
        return evaluate_static_bool(node, file_path=self.file)

    def _stmt_unconditionally_terminates(self, stmt: ast.stmt) -> bool:
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            return True
        if isinstance(stmt, ast.If):
            cond = self._eval_static_bool(stmt.test)
            if cond is True:
                return self._block_unconditionally_terminates(stmt.body)
            if cond is False:
                return bool(stmt.orelse) and self._block_unconditionally_terminates(
                    stmt.orelse
                )
            return (
                bool(stmt.orelse)
                and self._block_unconditionally_terminates(stmt.body)
                and self._block_unconditionally_terminates(stmt.orelse)
            )
        return False

    def _block_unconditionally_terminates(self, stmts: list[ast.stmt]) -> bool:
        return any(self._stmt_unconditionally_terminates(stmt) for stmt in stmts)

    def _visit_stmt_list(self, stmts: list[ast.stmt]) -> None:
        for index, stmt in enumerate(stmts):
            self.visit(stmt)
            if self._stmt_unconditionally_terminates(stmt):
                self._record_unreachable_import_defs(stmts[index + 1 :])
                break

    @staticmethod
    def _is_version_conditional_test(test: ast.expr) -> bool:
        from skylos.analysis.control_flow import (
            _extract_version_tuple,
            _is_sys_version_info_node,
        )

        if not isinstance(test, ast.Compare) or not test.comparators:
            return False
        if _is_sys_version_info_node(test.left):
            return _extract_version_tuple(test.comparators[0]) is not None
        if _is_sys_version_info_node(test.comparators[0]):
            return _extract_version_tuple(test.left) is not None
        return False

    def visit_If(self, node: ast.If) -> None:
        condition = self._eval_static_bool(node.test)
        self.visit(node.test)
        self._complexity_stack[-1] += 1

        is_version_conditional = self._is_version_conditional_test(node.test)

        if condition is True:
            self._visit_stmt_list(node.body)
        elif condition is False:
            self._visit_stmt_list(node.orelse)
        else:
            entry = self._copy_module_import_bindings()
            with self._module_import_region(node, "if-body"):
                if is_version_conditional:
                    for statement in node.body:
                        self._mark_version_conditional(statement)
                self._visit_stmt_list(node.body)
            body_state = self._copy_module_import_bindings()
            self._module_import_bindings = entry
            with self._module_import_region(node, "if-else"):
                if is_version_conditional:
                    for statement in node.orelse:
                        self._mark_version_conditional(statement)
                self._visit_stmt_list(node.orelse)
            else_state = self._copy_module_import_bindings()
            self._merge_module_import_bindings([body_state, else_state])

    def _mark_version_conditional(self, node: ast.AST) -> None:
        for child in ast.walk(node):
            if hasattr(child, "lineno"):
                self.version_conditional_lines.add(child.lineno)

    def visit_For(self, node: ast.For) -> None:
        self._complexity_stack[-1] += 1

        self._note_attribute_reflection(
            node.iter, node.target, self._loop_filter_tests(node.body), node.body
        )
        self._note_loop_element_type(node.iter, node.target)
        self.visit(node.iter)
        self._bind_target(node.target, node.lineno, suppress_discards=True)

        self._visit_stmt_list(node.body)
        self._visit_stmt_list(node.orelse)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self._complexity_stack[-1] += 1

        self.visit(node.iter)
        self._bind_target(node.target, node.lineno, suppress_discards=True)

        self._visit_stmt_list(node.body)
        self._visit_stmt_list(node.orelse)

    def visit_While(self, node: ast.While) -> None:
        self._complexity_stack[-1] += 1

        condition = self._eval_static_bool(node.test)
        self.visit(node.test)
        if condition is not False:
            self._visit_stmt_list(node.body)
        self._visit_stmt_list(node.orelse)

    def visit_Try(self, node: ast.Try) -> None:
        self._complexity_stack[-1] += len(node.handlers)

        is_import_error_handler = any(
            _exception_type_leaf_names(h.type) & IMPORT_FALLBACK_EXCEPTIONS
            for h in node.handlers
        )

        if is_import_error_handler:
            for stmt in node.body:
                for target in self._import_targets_from_stmt(stmt):
                    self._conditional_import_targets.add(target)

            has_flag = False
            for stmt in node.body:
                if isinstance(stmt, ast.Assign):
                    for t in stmt.targets:
                        if isinstance(t, ast.Name) and (
                            t.id.startswith("HAS_") or t.id.startswith("HAVE_")
                        ):
                            has_flag = True
                            break

            if has_flag:
                for stmt in node.body:
                    if isinstance(stmt, ast.Import):
                        for alias in stmt.names:
                            target = (
                                alias.asname
                                if alias.asname
                                else alias.name.split(".", 1)[0]
                            )
                            self.add_ref(target)
                    elif isinstance(stmt, ast.ImportFrom) and stmt.module:
                        for alias in stmt.names:
                            if alias.name == "*":
                                continue
                            full_name = f"{stmt.module}.{alias.name}"
                            self.add_ref(full_name)

        track_module_imports = not self.current_function_scope and not self.cls
        entry = self._copy_module_import_bindings() if track_module_imports else None
        failure_states = [entry] if track_module_imports else []
        normal_exit = True
        with self._module_import_region(node, "try-body"):
            for index, statement in enumerate(node.body):
                if track_module_imports and normal_exit:
                    failure_states.append(self._copy_module_import_bindings())
                self.visit(statement)
                if self._stmt_unconditionally_terminates(statement):
                    self._record_unreachable_import_defs(node.body[index + 1 :])
                    normal_exit = False
                    break
        normal_state = (
            self._copy_module_import_bindings() if track_module_imports else None
        )
        if track_module_imports:
            self._merge_module_import_bindings(failure_states)
            failure_state = self._copy_module_import_bindings()
        else:
            failure_state = None
        exits = []
        for index, handler in enumerate(node.handlers):
            if track_module_imports and failure_state is not None:
                self._module_import_bindings = {
                    name: set(targets) for name, targets in failure_state.items()
                }
            prefix = "handler"
            if not isinstance(node, ast.Try):
                prefix = "star-handler"
            with self._module_import_region(node, f"{prefix}:{index}"):
                self.visit(handler)
            if track_module_imports:
                exits.append(self._copy_module_import_bindings())
        if track_module_imports and normal_state is not None:
            self._module_import_bindings = normal_state
        if normal_exit:
            with self._module_import_region(node, "try-else"):
                self._visit_stmt_list(node.orelse)
            if track_module_imports:
                exits.append(self._copy_module_import_bindings())
        if track_module_imports:
            self._merge_module_import_bindings(exits if exits else [entry])
        self._visit_stmt_list(node.finalbody)

    if hasattr(ast, "TryStar"):
        visit_TryStar = visit_Try

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars:
                self._bind_target(item.optional_vars, node.lineno)

                if isinstance(item.context_expr, ast.Call):
                    type_name = self._get_call_type(item.context_expr)
                    if type_name and isinstance(item.optional_vars, ast.Name):
                        var_qname = self._compute_variable_name(item.optional_vars.id)
                        self.inferred_types[var_qname] = type_name

        self._visit_stmt_list(node.body)

    visit_AsyncWith = visit_With

    def _get_decorator_name(self, deco: ast.expr) -> Optional[str]:
        if isinstance(deco, ast.Name):
            return deco.id
        elif isinstance(deco, ast.Attribute):
            parent = self._get_decorator_name(deco.value)
            if parent:
                return f"{parent}.{deco.attr}"
            return deco.attr
        elif isinstance(deco, ast.Call):
            return self._get_decorator_name(deco.func)
        return None

    def _registers_decorated_function(self, deco: ast.expr, deco_name: str) -> bool:
        target = deco
        if isinstance(deco, ast.Call):
            target = deco.func
        project_defined = False
        if isinstance(target, ast.Name):
            if target.id in self._module_wrapper_names:
                project_defined = True
            elif target.id in self.alias and "." in self.mod:
                package = self.mod.split(".", 1)[0]
                project_defined = self.alias[target.id].startswith(package + ".")
        return is_registration_decorator(
            deco_name,
            self._resolve_callee_fqname(target),
            project_defined=project_defined,
        )

    def _local_binding_shadows_alias(
        self, name: str, current_definition: str | None = None
    ) -> bool:
        if self.current_function_scope and self.local_var_maps:
            for scope_map in reversed(self.local_var_maps):
                if scope_map.get(name) != current_definition and name in scope_map:
                    return True

        candidates = []
        if self.cls:
            candidates.append(".".join(filter(None, [self.mod, self.cls, name])))
        candidates.append(f"{self.mod}.{name}" if self.mod else name)

        if any(
            candidate in self._stub_binding_lines and candidate != current_definition
            for candidate in candidates
        ):
            return True
        for candidate in candidates:
            if candidate == current_definition:
                continue
            for d in self._defs_by_name.get(candidate, ()):
                if d.type != "import":
                    return True
        return False

    def _resolve_alias_prefix(
        self, name: str, current_definition: str | None = None
    ) -> str:
        head = name.split(".", 1)[0]
        if self._local_binding_shadows_alias(head, current_definition):
            return name
        if name in self.alias:
            return self.alias[name]
        if "." not in name:
            return name
        _, rest = name.split(".", 1)
        target = self.alias.get(head)
        if target:
            return f"{target}.{rest}"
        return name

    def _alias_binding_is_active(
        self,
        name: str,
        current_definition: str | None = None,
    ) -> bool:
        alias_line = self._alias_binding_lines.get(name)
        if alias_line is None:
            return False

        if self.current_function_scope and self.local_var_maps:
            if any(name in scope_map for scope_map in self.local_var_maps):
                return False

        candidates = []
        if self.cls:
            candidates.append(".".join(filter(None, [self.mod, self.cls, name])))
        candidates.append(f"{self.mod}.{name}" if self.mod else name)
        latest_local_line = -1
        for candidate in candidates:
            if candidate == current_definition:
                continue
            for definition in self._defs_by_name.get(candidate, ()):
                if definition.type != "import":
                    line = max(getattr(definition, "suppression_lines", {definition.line}))
                    if line > latest_local_line:
                        latest_local_line = line
        latest_local_line = max(
            latest_local_line,
            max(
                (
                    self._stub_binding_lines.get(candidate, -1)
                    for candidate in candidates
                    if candidate != current_definition
                ),
                default=-1,
            ),
        )
        return alias_line > latest_local_line

    def _is_typing_protocol_base(
        self, base_expr: ast.expr, current_definition: str | None = None
    ) -> bool:
        """True only for bases that resolve to typing(.extensions).Protocol.

        The reaching lexical import identifies the provider; the spelling
        ``Protocol`` alone does not establish a typing contract.
        """
        return id(base_expr) in self._typing_protocol_bases

    def _is_numba_overload_decorator(
        self, name: str, current_definition: str | None = None
    ) -> bool:
        head = name.split(".", 1)[0]
        if self._local_binding_shadows_alias(head, current_definition):
            return False
        return (
            self._resolve_alias_prefix(name, current_definition)
            in NUMBA_OVERLOAD_DECORATORS
        )

    def _analyze_decorator_args(self, deco: ast.expr) -> None:
        if not isinstance(deco, ast.Call):
            return

        for arg in deco.args:
            self.visit(arg)
        for kw in deco.keywords:
            self.visit(kw.value)

            if kw.arg in ("default", "factory", "validator", "converter"):
                if isinstance(kw.value, ast.Name):
                    self.add_ref(self.qual(kw.value.id))

    def _type_parameter_names(self, node: ast.AST) -> set[str]:
        return {
            name
            for type_param in getattr(node, "type_params", ())
            if isinstance((name := getattr(type_param, "name", None)), str)
        }

    def _is_active_type_parameter(self, name: str) -> bool:
        return any(
            name in scope for scope in reversed(self._type_parameter_scope_stack)
        )

    def _visit_type_parameter_annotations(self, node: ast.AST) -> None:
        for type_param in getattr(node, "type_params", ()):
            self.visit_annotation(getattr(type_param, "bound", None))
            self.visit_annotation(getattr(type_param, "default_value", None))

    def _in_class_body(self) -> bool:
        return bool(
            self.cls
            and self._class_body_depths
            and self._class_body_depths[-1] == len(self.current_function_scope)
        )

    def _binding_map(self) -> dict[str, str] | None:
        if self._in_class_body():
            return self._class_bindings[-1]
        if self.current_function_scope and self.local_var_maps:
            return self.local_var_maps[-1]
        return None

    def _remember_binding(self, name: str, qualified: str) -> None:
        bindings = self._binding_map()
        if bindings is not None:
            bindings[name] = qualified

    def _function_name(self, name: str) -> str:
        parts = (self.mod, self.cls, *self.current_function_scope, name)
        return ".".join(filter(None, parts))

    def visit_FunctionDef(
        self, node: Union[ast.FunctionDef, ast.AsyncFunctionDef]
    ) -> None:
        qualified_name = self._function_name(node.name)
        if self.cls:
            def_type = "method"
        else:
            def_type = "function"

        decorator_names = []
        for d in node.decorator_list:
            deco_name = self._get_decorator_name(d)
            if deco_name:
                decorator_names.append(deco_name)

        is_descriptor = node.name in (
            "__get__",
            "__set__",
            "__delete__",
            "__set_name__",
        )
        if is_descriptor and self.cls:
            self.descriptor_classes.add(
                f"{self.mod}.{self.cls}" if self.mod else self.cls
            )

        self.add_def(
            qualified_name,
            def_type,
            node.lineno,
            node=node,
            decorators=decorator_names,
            is_descriptor=is_descriptor,
        )
        for d in node.decorator_list:
            self.visit(d)
            self._analyze_decorator_args(d)
            if not self.current_function_scope and self.cls is None:
                decorator = self._resolve_callee_fqname(d)
                if decorator:
                    self._credit_module_call_imports(decorator)
        # Default expressions run in the defining scope, before the new name binds.
        self.visit_argument_defaults(node.args)
        self._note_module_import_binding(node.name, None)

        is_abstract_or_overload = False
        for deco in node.decorator_list:
            deco_name = self._get_decorator_name(deco)
            if deco_name in (
                "abstractmethod",
                "abc.abstractmethod",
                "overload",
                "typing.overload",
                "typing_extensions.overload",
            ):
                is_abstract_or_overload = True
                break

        is_explicit_override = bool(self.cls) and any(
            deco_name in OVERRIDE_DECORATORS for deco_name in decorator_names
        )

        if self.cls and self.cls in self.abc_classes and is_abstract_or_overload:
            if self.cls not in self.abstract_methods:
                self.abstract_methods[self.cls] = set()
            self.abstract_methods[self.cls].add(node.name)

        if self.cls and self._in_protocol_class:
            if self.cls not in self.protocol_method_names:
                self.protocol_method_names[self.cls] = set()
            self.protocol_method_names[self.cls].add(node.name)

        prev_abstract_overload = getattr(self, "_in_abstract_or_overload", False)
        self._in_abstract_or_overload = is_abstract_or_overload

        for deco in node.decorator_list:
            deco_name = self._get_decorator_name(deco)
            if deco_name:
                if deco_name in (
                    "property",
                    "cached_property",
                    "functools.cached_property",
                    "hybrid_property",
                ):
                    self.add_ref(qualified_name)
                    if self.cls:
                        self.property_chains[
                            f"{self.mod}.{self.cls}" if self.mod else self.cls
                        ][node.name] = {"getter": qualified_name}
                elif deco_name.endswith((".setter", ".deleter")):
                    self.add_ref(qualified_name)
                    if self.cls:
                        prop_name = deco_name.rsplit(".", 1)[0]
                        class_key = f"{self.mod}.{self.cls}" if self.mod else self.cls
                        if prop_name not in self.property_chains[class_key]:
                            self.property_chains[class_key][prop_name] = {}
                        chain_type = (
                            "setter" if deco_name.endswith(".setter") else "deleter"
                        )
                        self.property_chains[class_key][prop_name][chain_type] = (
                            qualified_name
                        )
                elif self._registers_decorated_function(deco, deco_name):
                    self.add_ref(qualified_name)
                    for definition in reversed(self.defs):
                        if (
                            definition.name == qualified_name
                            and definition.line == node.lineno
                        ):
                            definition._framework_decorator_ref_count += 1
                            break
                elif isinstance(deco, ast.Call) and self._is_numba_overload_decorator(
                    deco_name, current_definition=qualified_name
                ):
                    self.add_ref(qualified_name)
                elif deco_name in self.local_registration_decorators:
                    self.add_ref(qualified_name)

        self._remember_binding(node.name, qualified_name)

        prev_function_qname = self._current_function_qname
        self._current_function_qname = qualified_name

        self._complexity_stack.append(1)

        prev_alias = dict(self.alias)
        prev_alias_lines = dict(self._alias_binding_lines)
        self.current_function_scope.append(node.name)
        self._function_node_stack.append(node)
        self._function_qnames.append(qualified_name)
        self.local_var_maps.append({})
        self._local_import_maps.append({})
        self._local_import_timelines.append(None)
        self._local_dotted_imports.append({})
        self._local_import_fallback_reads.append(_function_import_fallback_reads(node))
        self.local_type_maps.append({})
        self.local_constants.append({})

        old_params = self.current_function_params
        self._param_stack.append(old_params)
        self.current_function_params = []

        prev_nonlocals = self._nonlocal_names
        self._nonlocal_names = set()
        prev_globals = self._global_names
        self._global_names = set()
        scope_nodes = list(_scope_nodes(node.body))
        self._function_scope_nodes.append(scope_nodes)
        self._function_bound_names.append(set())
        self._nonlocal_import_owners.append({})

        all_args = []
        all_args.extend(node.args.posonlyargs)
        all_args.extend(node.args.args)
        all_args.extend(node.args.kwonlyargs)

        skip_params = (
            self._in_protocol_class
            or getattr(self, "_in_abstract_or_overload", False)
            or is_explicit_override
            or id(node) in self._type_checking_function_ids
            or _has_signature_stub_body(node)
        )

        for arg in all_args:
            param_name = f"{qualified_name}.{arg.arg}"
            if not skip_params and not _is_intentional_discard_name(arg.arg):
                self.add_def(
                    param_name, "parameter", getattr(arg, "lineno", node.lineno)
                )
            self.current_function_params.append((arg.arg, param_name))

            if arg.annotation:
                type_str = self._annotation_to_string(arg.annotation)
                if type_str:
                    self.inferred_types[param_name] = type_str
                class_type = self._annotated_class(arg.annotation)
                if class_type:
                    self._receiver_types[(qualified_name, arg.arg)] = class_type

        if node.args.vararg:
            va = node.args.vararg
            param_name = f"{qualified_name}.{va.arg}"
            if not skip_params and not _is_intentional_discard_name(va.arg):
                self.add_def(
                    param_name, "parameter", getattr(va, "lineno", node.lineno)
                )
            self.current_function_params.append((va.arg, param_name))

        if node.args.kwarg:
            ka = node.args.kwarg
            param_name = f"{qualified_name}.{ka.arg}"
            if not skip_params and not _is_intentional_discard_name(ka.arg):
                self.add_def(
                    param_name, "parameter", getattr(ka, "lineno", node.lineno)
                )
            self.current_function_params.append((ka.arg, param_name))

        type_parameter_names = self._type_parameter_names(node)
        if type_parameter_names:
            self._type_parameter_scope_stack.append(type_parameter_names)
            self._type_parameter_import_floors.append(len(self._local_import_maps) - 1)

            current_params = self.current_function_params
            self.current_function_params = []
            try:
                self._visit_type_parameter_annotations(node)
            finally:
                self.current_function_params = current_params

        self.visit_argument_annotations(node.args)
        current_params = self.current_function_params
        self.current_function_params = []
        try:
            self.visit_annotation(node.returns)
        finally:
            self.current_function_params = current_params

        if node.returns:
            return_type = self._annotation_to_string(node.returns)
            if return_type:
                q_defs = self._defs_by_name.get(qualified_name)
                if q_defs:
                    q_defs[0].return_type = return_type

        previous_binding_owner = self._binding_scope_owner
        previous_class_owner = self._binding_class_owner
        self._binding_scope_owner = qualified_name
        self._binding_class_owner = None
        # After the signature, which is read in the enclosing scope.
        self._function_bound_names[-1] = _function_bound_names(scope_nodes)
        self._predeclare_local_imports(scope_nodes)
        self._visit_stmt_list(node.body)
        self._binding_scope_owner = previous_binding_owner
        self._binding_class_owner = previous_class_owner

        complexity = self._complexity_stack.pop()
        q_defs = self._defs_by_name.get(qualified_name)
        if q_defs:
            q_defs[0].complexity = complexity

        if self._nonlocal_names or (
            prev_function_qname and self._free_vars.get(qualified_name)
        ):
            if q_defs:
                q_defs[0].is_closure = True
                q_defs[0].closes_over = self._free_vars.get(qualified_name, set())

        self.current_function_scope.pop()
        self._function_node_stack.pop()
        self._function_qnames.pop()
        self.current_function_params = self._param_stack.pop()
        self.local_var_maps.pop()
        self._local_import_maps.pop()
        self._local_import_timelines.pop()
        self._function_scope_nodes.pop()
        self._function_bound_names.pop()
        self._nonlocal_import_owners.pop()
        self._local_dotted_imports.pop()
        self._local_import_fallback_reads.pop()
        self.local_type_maps.pop()
        self.local_constants.pop()
        if type_parameter_names:
            self._type_parameter_scope_stack.pop()
            self._type_parameter_import_floors.pop()

        self.alias = prev_alias
        self._alias_binding_lines = prev_alias_lines
        self._current_function_qname = prev_function_qname
        self._nonlocal_names = prev_nonlocals
        self._global_names = prev_globals
        self._in_abstract_or_overload = prev_abstract_overload

    visit_AsyncFunctionDef = visit_FunctionDef

    @staticmethod
    def _lambda_param_names(args: ast.arguments) -> set[str]:
        names = {arg.arg for arg in args.posonlyargs}
        names.update(arg.arg for arg in args.args)
        names.update(arg.arg for arg in args.kwonlyargs)
        if args.vararg:
            names.add(args.vararg.arg)
        if args.kwarg:
            names.add(args.kwarg.arg)
        return names

    def _is_lambda_param(self, name: str) -> bool:
        return any(name in scope for scope in self._lambda_scope_stack)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self._lambda_counter += 1

        scope_parts = [self.mod]
        if self.cls:
            scope_parts.append(self.cls)
        if self.current_function_scope:
            scope_parts.extend(self.current_function_scope)

        lambda_name = f"<lambda_{self._lambda_counter}>"
        qualified_name = ".".join(filter(None, scope_parts + [lambda_name]))

        self.add_def(qualified_name, "lambda", node.lineno, node=node, is_lambda=True)
        self.visit_argument_defaults(node.args)
        self._deferred_expressions.append(node)
        self._lambda_scope_stack.append(self._lambda_param_names(node.args))
        self._lambda_walrus_stack.append(
            {
                child.target.id
                for child in _scope_nodes([node.body])
                if isinstance(child, ast.NamedExpr)
            }
        )
        try:
            self.visit(node.body)
        finally:
            self._lambda_scope_stack.pop()
            self._lambda_walrus_stack.pop()
            self._deferred_expressions.pop()

    def _visit_comprehension_scope(
        self,
        node: Union[ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp],
    ) -> None:
        self._comprehension_scope_stack.append({})
        # Only the first iterable of a generator expression is read right away.
        deferred = node if isinstance(node, ast.GeneratorExp) else None

        for position, generator in enumerate(node.generators):
            self._note_attribute_reflection(
                generator.iter,
                generator.target,
                generator.ifs,
                [
                    *generator.ifs,
                    getattr(node, "elt", None),
                    getattr(node, "value", None),
                ],
            )
            self._note_loop_element_type(generator.iter, generator.target)
            self.visit(generator.iter)
            if deferred is not None and position == 0:
                self._deferred_expressions.append(deferred)

            self._bind_comprehension_target(generator.target, node.lineno)

            for if_clause in generator.ifs:
                self.visit(if_clause)

        if hasattr(node, "elt"):
            self.visit(node.elt)
        elif hasattr(node, "key"):
            self.visit(node.key)
            self.visit(node.value)

        if deferred is not None:
            self._deferred_expressions.pop()
        self._comprehension_scope_stack.pop()

    def _bind_comprehension_target(self, target: ast.expr, lineno: int) -> None:
        if isinstance(target, ast.Name):
            if self._comprehension_scope_stack:
                self._comprehension_scope_stack[-1][target.id] = True
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._bind_comprehension_target(elt, lineno)
        elif isinstance(target, ast.Starred):
            self._bind_comprehension_target(target.value, lineno)
        elif isinstance(target, (ast.Attribute, ast.Subscript)):
            self.visit(target)

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comprehension_scope(node)

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._visit_comprehension_scope(node)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comprehension_scope(node)

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._visit_comprehension_scope(node)

    def visit_Match(self, node: ast.Match) -> None:
        self.visit(node.subject)

        for case in node.cases:
            self._visit_match_case(case)

    def _visit_match_case(self, case: ast.match_case) -> None:
        self._complexity_stack[-1] += 1

        self._visit_pattern(case.pattern)

        if case.guard:
            self.visit(case.guard)

        self._visit_stmt_list(case.body)

    def _visit_pattern(self, pattern: ast.pattern) -> None:
        pattern_type = type(pattern).__name__

        if pattern_type == "MatchValue":
            self.visit(pattern.value)

        elif pattern_type == "MatchSingleton":
            pass

        elif pattern_type == "MatchSequence":
            for p in pattern.patterns:
                self._visit_pattern(p)

        elif pattern_type == "MatchMapping":
            for key in pattern.keys:
                self.visit(key)
            for p in pattern.patterns:
                self._visit_pattern(p)
            if pattern.rest:
                self._bind_target(
                    ast.Name(id=pattern.rest, ctx=ast.Store()),
                    getattr(pattern, "lineno", 0),
                )

        elif pattern_type == "MatchClass":
            self.visit(pattern.cls)
            for p in pattern.patterns:
                self._visit_pattern(p)
            for p in pattern.kwd_patterns:
                self._visit_pattern(p)

        elif pattern_type == "MatchStar":
            if pattern.name:
                self._bind_target(
                    ast.Name(id=pattern.name, ctx=ast.Store()),
                    getattr(pattern, "lineno", 0),
                )

        elif pattern_type == "MatchAs":
            if pattern.pattern:
                self._visit_pattern(pattern.pattern)
            if pattern.name:
                self._bind_target(
                    ast.Name(id=pattern.name, ctx=ast.Store()),
                    getattr(pattern, "lineno", 0),
                )

        elif pattern_type == "MatchOr":
            for p in pattern.patterns:
                self._visit_pattern(p)

    def _callback_import(self, expr: ast.expr) -> str | None:
        root = expr
        while isinstance(root, ast.Attribute):
            root = root.value
        if not isinstance(root, ast.Name) or not self._alias_binding_is_active(root.id):
            return None
        return self._resolve_alias_prefix(self._get_attr_chain(expr))

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        cname = f"{self.mod}.{node.name}"
        if self.cls is not None or self.current_function_scope:
            self._nested_class_names.add(cname)
        self.add_def(
            cname,
            "class",
            node.lineno,
            node=node,
            module_shadows_getattr=self._module_shadows_getattr,
        )
        self._note_module_import_binding(node.name, None)

        is_protocol = False
        for base in node.bases:
            base_expr = base.value if isinstance(base, ast.Subscript) else base
            if self._is_typing_protocol_base(base_expr, cname):
                is_protocol = True

        if is_protocol:
            self.protocol_classes.add(node.name)
            self.protocol_class_decls.add((cname, node.lineno))

        base_qnames = []

        for base in node.bases:
            base_expr = base.value if isinstance(base, ast.Subscript) else base
            base_name = None
            if isinstance(base_expr, ast.Name):
                base_name = base_expr.id
                if self._alias_binding_is_active(base_name, cname):
                    base_qnames.append(self.alias[base_name])
                elif not self.current_function_scope or not any(
                    base_name in scope_map for scope_map in self.local_var_maps
                ):
                    base_qnames.append(self.qual(base_name))
            elif isinstance(base_expr, ast.Attribute):
                base_name = base_expr.attr
                raw_qname = self._get_attr_chain(base_expr)
                head, separator, tail = raw_qname.partition(".")
                if separator and self._alias_binding_is_active(head, cname):
                    base_qnames.append(f"{self.alias[head]}.{tail}")

            if not base_name:
                continue

            if base_name == "ABC":
                self.abc_classes.add(node.name)

            elif base_name in self.abc_classes:
                if node.name not in self.abc_implementers:
                    self.abc_implementers[node.name] = []
                self.abc_implementers[node.name].append(base_name)

            elif base_name in self.protocol_classes:
                if node.name not in self.protocol_implementers:
                    self.protocol_implementers[node.name] = []
                self.protocol_implementers[node.name].append(base_name)

            if base_name in METACLASS_BASES:
                self.metaclass_classes.add(node.name)

        self.class_bases[cname] = base_qnames

        if _UNITTEST_CASE_BASES.intersection(base_qnames) and any(
            "runTest" in _class_body_bound_names(statement) for statement in node.body
        ):
            # TestCase() defaults to methodName="runTest": __init__ looks the
            # member up and shortDescription() reads its docstring, so an
            # assigned runTest is used even outside test discovery.
            self.add_ref(f"{cname}.runTest")

        for d in self._defs_by_name.get(cname, ()):
            if d.type == "class":
                d.base_classes = base_qnames
                break

        is_namedtuple = False
        is_enum = False
        is_orm_model = False
        self._class_base_simple_names[node.name] = tuple(
            base.id if isinstance(base, ast.Name) else base.attr
            for base in node.bases
            if isinstance(base, (ast.Name, ast.Attribute))
        )

        for base in node.bases:
            base_name = ""
            if isinstance(base, ast.Name):
                base_name = base.id
            elif isinstance(base, ast.Attribute):
                base_name = base.attr

            if base_name == "NamedTuple":
                is_namedtuple = True
            if (
                base_name in ("Enum", "IntEnum", "StrEnum", "Flag", "IntFlag")
                or base_name in DJANGO_CHOICES_BASES
                or (base_name == "Choices" and isinstance(base, ast.Attribute))
                or base_name in self.enum_classes
            ):
                # Django's TextChoices/IntegerChoices are enums whose members
                # are stored values, so an unreferenced member is not dead.
                is_enum = True
            if base_name in (
                "Model",
                "Document",
            ):
                is_orm_model = True

        if is_namedtuple:
            self.namedtuple_classes.add(node.name)
        if is_enum:
            self.enum_classes.add(node.name)
        if is_orm_model:
            self.orm_model_classes.add(node.name)

        for keyword in node.keywords:
            if keyword.arg == "metaclass":
                self.metaclass_classes.add(node.name)

        for deco in node.decorator_list:
            deco_name = self._get_decorator_name(deco)
            if deco_name in (
                "attr.s",
                "attr.attrs",
                "attrs",
                "attrs.define",
                "define",
                "attr.define",
                "attrs.frozen",
                "frozen",
                "attr.frozen",
            ):
                self.attrs_classes.add(node.name)
            self.visit(deco)

        type_parameter_names = self._type_parameter_names(node)
        if type_parameter_names:
            self._type_parameter_scope_stack.append(type_parameter_names)
            self._type_parameter_import_floors.append(len(self._local_import_maps))
            self._visit_type_parameter_annotations(node)

        for keyword in node.keywords:
            self.visit(keyword.value)

        prev_in_protocol = self._in_protocol_class
        self._in_protocol_class = is_protocol

        is_typed_dict = False
        for base in node.bases:
            base_path = ""
            if isinstance(base, ast.Name):
                base_path = base.id
            elif isinstance(base, ast.Attribute):
                base_path = self._get_decorator_name(base) or ""
            if base_path:
                last = base_path.split(".")[-1]
                if last == "TypedDict":
                    is_typed_dict = True
                    break

        self._typed_dict_stack.append(is_typed_dict)
        self._class_body_depths.append(len(self.current_function_scope))
        self._class_bindings.append({})

        is_cst = False
        is_dc = False

        for base in node.bases:
            base_name = ""
            if isinstance(base, ast.Attribute):
                base_name = base.attr
            elif isinstance(base, ast.Name):
                base_name = base.id

            self.visit(base)

            if base_name in {"CSTTransformer", "CSTVisitor"}:
                is_cst = True

        for decorator in node.decorator_list:

            def _is_dc(dec):
                if isinstance(dec, ast.Call):
                    target = dec.func
                else:
                    target = dec
                if isinstance(target, ast.Name):
                    return target.id == "dataclass"
                if isinstance(target, ast.Attribute):
                    return target.attr == "dataclass"
                return False

            if _is_dc(decorator):
                is_dc = True

        prev = self.cls
        if is_cst:
            self.in_cst_class += 1

        self.cls = node.name
        if self._function_node_stack:
            for callback in local_callbacks(
                node, self._function_node_stack[-1], self._callback_import
            ):
                self.add_ref(self._function_name(callback))
        self._dataclass_stack.append(is_dc)

        for stmt in node.body:
            if isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    if isinstance(target, ast.Name) and target.id == "__slots__":
                        self.slotted_classes.add(cname)

        previous_binding_owner = self._binding_scope_owner
        previous_class_owner = self._binding_class_owner
        self._binding_scope_owner = None
        self._binding_class_owner = (cname, node.lineno)
        previous_globals = self._global_names
        self._global_names = set()
        self._class_table_constants.update(_class_dict_string_ids(node))
        for b in node.body:
            self.visit(b)
        self._binding_scope_owner = previous_binding_owner
        self._binding_class_owner = previous_class_owner
        self._global_names = previous_globals

        self.cls = prev
        self._dataclass_stack.pop()
        self._typed_dict_stack.pop()
        self._class_body_depths.pop()
        self._class_bindings.pop()

        if is_cst:
            self.in_cst_class -= 1

        if type_parameter_names:
            self._type_parameter_scope_stack.pop()
            self._type_parameter_import_floors.pop()

        self._in_protocol_class = prev_in_protocol

    def visit_Global(self, node: ast.Global) -> None:
        bindings = self._binding_map()
        if bindings is not None:
            self._global_names.update(node.names)
            for name in node.names:
                bindings[name] = f"{self.mod}.{name}" if self.mod else name

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        if self._in_class_body():
            self._bind_class_nonlocals(node.names)
            return
        self._nonlocal_names.update(node.names)

        if self._current_function_qname:
            self._free_vars[self._current_function_qname].update(node.names)

        for name in node.names:
            if self._nonlocal_import_owners:
                owner = self._nonlocal_import_owner(name)
                if owner is not None:
                    self._nonlocal_import_owners[-1][name] = owner
            outer_qname = None
            for outer_params in reversed(self._param_stack):
                for param_name, param_full_name in outer_params:
                    if name == param_name:
                        outer_qname = param_full_name
                        break
                if outer_qname:
                    break
            if not outer_qname and self.local_var_maps:
                for scope_map in reversed(self.local_var_maps[:-1]):
                    if name in scope_map:
                        outer_qname = scope_map[name]
                        break
            if not outer_qname:
                outer_qname = self.qual(name)

            self.add_ref(outer_qname)
            if self.current_function_scope and self.local_var_maps:
                self.local_var_maps[-1][name] = outer_qname

    def _bind_class_nonlocals(self, names: list[str]) -> None:
        # Class bodies share the enclosing function's frame in the visitor.
        params = [*self._param_stack, self.current_function_params]
        for name in names:
            for scope, args in zip(reversed(self.local_var_maps), reversed(params)):
                target = scope.get(name) or dict(args).get(name)
                if target:
                    self._class_bindings[-1][name] = target
                    break

    def _record_skipped_local_binding(self, name_simple: str, var_name: str) -> None:
        bindings = self._binding_map()
        if bindings is not None:
            bindings[name_simple] = var_name
            if not any(d.name == var_name for d in self.defs):
                self._skipped_local_defs.add(var_name)

    def _bind_name_target(
        self, target: ast.Name, lineno: int, *, suppress_discards: bool
    ) -> None:
        name_simple = target.id
        var_name = self._compute_variable_name(name_simple)
        skip_definition = self._should_skip_variable_def(name_simple) or (
            suppress_discards and _is_intentional_discard_name(name_simple)
        )
        if not skip_definition:
            self.add_def(var_name, "variable", lineno)
        self._remember_binding(name_simple, var_name)

    def _bind_target(
        self,
        target: ast.expr,
        lineno: int,
        *,
        suppress_discards: bool = False,
    ) -> None:
        if isinstance(target, ast.Name):
            self._bind_name_target(
                target, lineno, suppress_discards=suppress_discards
            )
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._bind_target(
                    elt,
                    lineno,
                    suppress_discards=suppress_discards,
                )
        elif isinstance(target, ast.Starred):
            self._bind_target(
                target.value,
                lineno,
                suppress_discards=suppress_discards,
            )
        elif isinstance(target, (ast.Attribute, ast.Subscript)):
            self.visit(target)

    def _compute_variable_name(self, name_simple: str) -> str:
        bindings = self._binding_map()
        if bindings is not None and name_simple in bindings:
            return bindings[name_simple]
        return self._function_name(name_simple)

    def _should_skip_variable_def(self, name_simple: str) -> bool:
        if (
            name_simple == "METADATA_DEPENDENCIES"
            and self.cls
            and self.in_cst_class > 0
        ):
            return True
        if (
            name_simple in {"__all__", "__lazy_modules__"}
            and not self.current_function_scope
            and not self.cls
        ):
            return True
        return False

    def visit_Assign(self, node: ast.Assign) -> None:
        const_val = extract_constant_string(node.value)
        if const_val is not None:
            if len(self.local_constants) > 0:
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        self.local_constants[-1][t.id] = const_val
        self._record_scope_string_constant(node.targets, const_val)

        pattern = self._dynamic_name_pattern(node.value, lookup_names=False)
        for t in node.targets:
            if isinstance(t, ast.Name):
                key = (self._current_function_qname or "", t.id)
                if pattern:
                    self._name_patterns[key] = pattern
                else:
                    self._name_patterns.pop(key, None)

        declaration_only = (
            self._is_type_stub
            and not self.current_function_scope
            and _is_stub_declaration(node)
        )
        self._credit_rebinding_reads(node)
        for target in node.targets:
            self._process_target_for_def(target, declaration_only=declaration_only)
        self._record_orm_declarative_fields(node.targets, node.value)

        self._try_infer_types_from_call(node)
        self._process_textual_bindings(node)
        self._extract_string_refs(node.value)
        self.generic_visit(node)
        if self._in_class_body():
            # The RHS of a class assignment can read the previous binding.
            for name in _target_names(list(node.targets)):
                self._class_bindings[-1].setdefault(name, self._function_name(name))
        callable_target = None
        if (
            self._alternative_import_names
            and not self.current_function_scope
            and self.cls is None
            and not self._module_binding_path
            and isinstance(node.value, (ast.Name, ast.Attribute))
        ):
            candidate = self._resolve_callee_fqname(node.value)
            candidate = self._module_callable_bindings.get(candidate, candidate)
            if candidate in self._defs_by_name:
                callable_target = candidate
        for target in node.targets:
            self._forget_module_import_target(target)
            if callable_target and isinstance(target, ast.Name):
                self._module_callable_bindings[self.qual(target.id)] = callable_target
        self._track_instance_attr_types(node)

    def _record_orm_declarative_fields(self, targets, value) -> None:
        if not self._in_class_body():
            return
        if not isinstance(value, ast.Call):
            return
        func = value.func
        called = (
            func.id
            if isinstance(func, ast.Name)
            else func.attr
            if isinstance(func, ast.Attribute)
            else None
        )
        if called is None:
            return
        if called not in ORM_DECLARATIVE_CONSTRUCTORS:
            bases = self._class_base_simple_names.get(self.cls, ())
            declarative = bool(bases) and (
                bool(_FIELD_CONSTRUCTOR_RE.match(called))
                # django-filter: declared filters on a FilterSet.
                or (
                    called.endswith("Filter")
                    and any(base.endswith(("FilterSet", "FilterSetMixin")) for base in bases)
                )
                # Wagtail StructBlock/StreamBlock: child blocks declared as
                # class attributes.
                or (
                    called.endswith("Block")
                    and any(base.endswith("Block") for base in bases)
                )
            )
            if not declarative:
                return
        for target in targets:
            if isinstance(target, ast.Name):
                self.orm_declarative_fields.add(
                    self._compute_variable_name(target.id)
                )

    def visit_TypeAlias(self, node: ast.AST) -> None:
        name_node = getattr(node, "name", None)
        if isinstance(name_node, ast.Name):
            self.type_alias_names.add(name_node.id)

        type_parameter_names = self._type_parameter_names(node)
        if type_parameter_names:
            self._type_parameter_scope_stack.append(type_parameter_names)
            self._type_parameter_import_floors.append(len(self._local_import_maps))
            self._visit_type_parameter_annotations(node)

        self.visit_annotation(getattr(node, "value", None))

        if type_parameter_names:
            self._type_parameter_scope_stack.pop()
            self._type_parameter_import_floors.pop()

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.visit_annotation(node.annotation)

        if isinstance(node.target, ast.Name):
            ann = node.annotation
            is_type_alias = False
            if isinstance(ann, ast.Name) and ann.id == "TypeAlias":
                is_type_alias = True
            elif isinstance(ann, ast.Attribute) and ann.attr == "TypeAlias":
                is_type_alias = True
            elif isinstance(ann, ast.Subscript):
                if (
                    isinstance(ann.value, ast.Attribute)
                    and ann.value.attr == "TypeAlias"
                ):
                    is_type_alias = True

            if is_type_alias:
                self.type_alias_names.add(node.target.id)

        if node.value:
            self.visit(node.value)
            self._extract_string_refs(node.value)
            self._record_orm_declarative_fields([node.target], node.value)
            self._record_scope_string_constant(
                [node.target], extract_constant_string(node.value)
            )

        def _define(t):
            if isinstance(t, ast.Name):
                name_simple = t.id
                if self._should_skip_variable_def(name_simple):
                    return
                var_name = self._compute_variable_name(name_simple)

                in_typeddict = bool(
                    self._typed_dict_stack and self._typed_dict_stack[-1]
                )
                # A TypedDict declared inside a function still has a class
                # body: its annotations are dict keys, not local variables.
                in_typeddict_body = self._in_class_body()
                is_annotation_only = node.value is None

                if in_typeddict and in_typeddict_body and is_annotation_only:
                    return

                if (
                    self._is_type_stub
                    and not self.current_function_scope
                    and _is_stub_declaration(node)
                ):
                    self._stub_binding_lines[var_name] = t.lineno
                else:
                    self.add_def(var_name, "variable", t.lineno)

                if (
                    self._dataclass_stack
                    and self._dataclass_stack[-1]
                    and in_typeddict_body
                ):
                    self.dataclass_fields.add(var_name)

                self._remember_binding(name_simple, var_name)

                type_str = self._annotation_to_string(node.annotation)
                if type_str:
                    self.inferred_types[var_name] = type_str

            elif isinstance(t, (ast.Tuple, ast.List)):
                for elt in t.elts:
                    _define(elt)

        _define(node.target)
        if node.value is not None:
            self._forget_module_import_target(node.target)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if (
            not self.current_function_scope
            and not self.cls
            and isinstance(node.target, ast.Name)
            and node.target.id == "__all__"
        ):
            self.visit(node.value)
            return

        if isinstance(node.target, ast.Name):
            nm = node.target.id
            in_class_body = self._in_class_body()
            bindings = self._binding_map()
            var_name = self._compute_variable_name(nm)
            if bindings is not None and nm in bindings:
                if var_name not in self._skipped_local_defs:
                    self.add_ref(var_name)
            else:
                self.add_ref(self.qual(nm))

            self.add_def(var_name, "variable", node.lineno)
            if not in_class_body:
                self._remember_binding(nm, var_name)
            self.visit(node.value)
            if in_class_body:
                self._remember_binding(nm, var_name)
            return
        else:
            self.visit(node.target)
        self.visit(node.value)

    def _should_record_shadowed_alias(self, name_simple: str) -> bool:
        return (
            not self.current_function_scope
            and not self.cls
            and name_simple in self.alias
            and name_simple not in self._alternative_import_names
        )

    def _define_target_name(
        self,
        target_node: ast.Name,
        *,
        in_tuple_unpack: bool,
        declaration_only: bool,
    ) -> None:
        name_simple = target_node.id
        if self._should_skip_variable_def(name_simple):
            return

        var_name = self._compute_variable_name(name_simple)
        if in_tuple_unpack and _is_intentional_discard_name(name_simple):
            self._record_skipped_local_binding(name_simple, var_name)
            return

        in_class_body = self._in_class_body()
        if declaration_only:
            self._stub_binding_lines[var_name] = target_node.lineno
        else:
            self.add_def(var_name, "variable", target_node.lineno)

        if not in_class_body and self.current_function_scope and self.local_var_maps:
            self.local_var_maps[-1][name_simple] = var_name

        if self._should_record_shadowed_alias(name_simple):
            self._shadowed_module_aliases[name_simple] = var_name

    def _process_target_for_def(
        self,
        target_node: ast.expr,
        _in_tuple_unpack: bool = False,
        *,
        declaration_only: bool = False,
    ) -> None:
        if isinstance(target_node, ast.Name):
            self._define_target_name(
                target_node,
                in_tuple_unpack=_in_tuple_unpack,
                declaration_only=declaration_only,
            )
        elif isinstance(target_node, (ast.Tuple, ast.List)):
            for elt in target_node.elts:
                self._process_target_for_def(
                    elt, _in_tuple_unpack=True, declaration_only=declaration_only
                )
        elif isinstance(target_node, ast.Starred):
            self._process_target_for_def(
                target_node.value,
                _in_tuple_unpack=True,
                declaration_only=declaration_only,
            )

    def _iter_dunder_all_active_children(self, node: ast.AST):
        if isinstance(node, ast.If):
            yield node.test
            condition = self._eval_static_bool(node.test)
            if condition is True:
                yield from node.body
            elif condition is False:
                yield from node.orelse
            else:
                yield from node.body
                yield from node.orelse
            return
        if isinstance(node, ast.While) and self._eval_static_bool(node.test) is False:
            yield node.test
            yield from node.orelse
            return
        yield from ast.iter_child_nodes(node)

    def _iter_dunder_all_top_statements(self, statements: list[ast.stmt]):
        for statement in statements:
            if isinstance(statement, ast.If):
                condition = self._eval_static_bool(statement.test)
                if condition is not None and not self._contains_dunder_all_runtime_update(
                    statement.test
                ):
                    branch = statement.body if condition else statement.orelse
                    yield from self._iter_dunder_all_top_statements(branch)
                    continue
            yield statement

    def _finalize_dunder_all_exports(self, statements: list[ast.stmt]) -> None:
        export_names: set[str] | None = None
        observed_names: set[str] = set()
        saw_runtime_update = False

        for statement in self._iter_dunder_all_top_statements(statements):
            observed_names.update(self._observed_dunder_all_names(statement))
            matched, replacement = self._dunder_all_assignment(statement)
            if matched:
                saw_runtime_update = True
                export_names = replacement
                continue

            matched, additions = self._dunder_all_mutation(statement)
            if matched:
                saw_runtime_update = True
                if export_names is None or additions is None:
                    export_names = None
                else:
                    export_names.update(additions)
                continue

            if self._contains_dunder_all_runtime_update(statement):
                saw_runtime_update = True
                export_names = None

        self.exports.clear()
        self.all_exports.clear()
        self.has_explicit_all = saw_runtime_update and export_names is not None
        # Exact state can narrow an __init__ surface. When evaluation became
        # dynamic, retain observed names only as conservative export evidence.
        final_names = export_names if self.has_explicit_all else observed_names
        self.exports.update(final_names)
        self.all_exports.update(final_names)

    def _dunder_all_assignment(
        self, statement: ast.stmt
    ) -> tuple[bool, set[str] | None]:
        if isinstance(statement, ast.Assign):
            if any(
                isinstance(target, ast.Name) and target.id == "__all__"
                for target in statement.targets
            ):
                return True, self._static_dunder_all_names(statement.value)
            return False, None

        if (
            isinstance(statement, ast.AnnAssign)
            and isinstance(statement.target, ast.Name)
            and statement.target.id == "__all__"
            and statement.value is not None
        ):
            return True, self._static_dunder_all_names(statement.value)

        return False, None

    def _dunder_all_mutation(self, statement: ast.stmt) -> tuple[bool, set[str] | None]:
        if (
            isinstance(statement, ast.AugAssign)
            and isinstance(statement.target, ast.Name)
            and statement.target.id == "__all__"
        ):
            if not isinstance(statement.op, ast.Add):
                return True, None
            return True, self._static_dunder_all_names(statement.value)

        if not isinstance(statement, ast.Expr) or not isinstance(
            statement.value, ast.Call
        ):
            return False, None

        call = statement.value
        if not (
            isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id == "__all__"
        ):
            return False, None

        if call.func.attr == "append":
            if len(call.args) != 1 or call.keywords:
                return True, None
            value = self._extract_string_value(call.args[0])
            return True, {value} if value is not None else None

        if call.func.attr == "extend":
            if len(call.args) != 1 or call.keywords:
                return True, None
            return True, self._static_dunder_all_names(call.args[0])

        return True, None

    def _static_dunder_all_names(self, value: ast.expr) -> set[str] | None:
        if not isinstance(value, (ast.List, ast.Tuple)):
            return None

        names = set()
        for element in value.elts:
            name = self._extract_string_value(element)
            if name is None:
                return None
            names.add(name)
        return names

    def _observed_dunder_all_names(self, node: ast.AST) -> set[str]:
        if isinstance(
            node,
            (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda),
        ):
            return set()

        names: set[str] = set()
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "__all__"
            for target in node.targets
        ):
            names.update(self._partial_static_dunder_all_names(node.value))
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "__all__"
            and node.value is not None
        ):
            names.update(self._partial_static_dunder_all_names(node.value))
        elif (
            isinstance(node, ast.AugAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "__all__"
        ):
            names.update(self._partial_static_dunder_all_names(node.value))
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if (
                isinstance(node.func.value, ast.Name)
                and node.func.value.id == "__all__"
            ):
                if node.func.attr == "append" and len(node.args) == 1:
                    name = self._extract_string_value(node.args[0])
                    if name is not None:
                        names.add(name)
                elif node.func.attr == "extend" and len(node.args) == 1:
                    names.update(self._partial_static_dunder_all_names(node.args[0]))

        for child in self._iter_dunder_all_active_children(node):
            names.update(self._observed_dunder_all_names(child))
        return names

    def _partial_static_dunder_all_names(self, value: ast.expr) -> set[str]:
        if not isinstance(value, (ast.List, ast.Tuple)):
            return set()
        return {
            name
            for element in value.elts
            if (name := self._extract_string_value(element)) is not None
        }

    def _contains_dunder_all_runtime_update(self, node: ast.AST) -> bool:
        if isinstance(
            node,
            (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda),
        ):
            return False

        if isinstance(node, ast.Assign):
            targets_update = any(
                self._target_contains_dunder_all(target) for target in node.targets
            )
            return targets_update or self._contains_dunder_all_runtime_update(
                node.value
            )
        if isinstance(node, ast.AnnAssign):
            target_updates = (
                self._target_contains_dunder_all(node.target) and node.value is not None
            )
            return target_updates or (
                node.value is not None
                and self._contains_dunder_all_runtime_update(node.value)
            )
        if isinstance(node, ast.AugAssign):
            return self._target_contains_dunder_all(
                node.target
            ) or self._contains_dunder_all_runtime_update(node.value)
        if isinstance(node, ast.Delete):
            return any(
                self._target_contains_dunder_all(target) for target in node.targets
            )
        if isinstance(node, ast.NamedExpr):
            return self._target_contains_dunder_all(
                node.target
            ) or self._contains_dunder_all_runtime_update(node.value)
        if isinstance(node, ast.Call) and self._call_may_mutate_dunder_all(node):
            return True

        return any(
            self._contains_dunder_all_runtime_update(child)
            for child in self._iter_dunder_all_active_children(node)
        )

    def _target_contains_dunder_all(self, target: ast.AST) -> bool:
        if isinstance(target, ast.Name):
            return target.id == "__all__"
        if isinstance(target, (ast.Tuple, ast.List)):
            return any(self._target_contains_dunder_all(item) for item in target.elts)
        if isinstance(target, (ast.Attribute, ast.Subscript)):
            return self._target_contains_dunder_all(target.value)
        if isinstance(target, ast.Starred):
            return self._target_contains_dunder_all(target.value)
        return False

    def _call_may_mutate_dunder_all(self, call: ast.Call) -> bool:
        if (
            isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id == "__all__"
        ):
            return True
        return any(
            isinstance(node, ast.Name) and node.id == "__all__"
            for argument in (*call.args, *(keyword.value for keyword in call.keywords))
            for node in ast.walk(argument)
        )

    def _extract_string_value(self, elt: ast.expr) -> Optional[str]:
        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
            return elt.value
        if hasattr(elt, "s") and isinstance(elt.s, str):
            return elt.s
        return None

    def _extract_string_refs(self, node: ast.expr) -> None:
        if isinstance(node, ast.JoinedStr):
            pattern = self._extract_fstring_pattern(node)
            if pattern:
                self._string_ref_patterns.append(pattern)

        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
                fmt = node.left.value
                pattern = re.sub(r"%[sdirfx]", "*", fmt)
                if "*" in pattern:
                    self._string_ref_patterns.append(pattern)

        elif isinstance(node, ast.Call):
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "format"
                and isinstance(node.func.value, ast.Constant)
                and isinstance(node.func.value.value, str)
            ):
                fmt = node.func.value.value
                pattern = re.sub(r"\{[^}]*\}", "*", fmt)
                if "*" in pattern:
                    self._string_ref_patterns.append(pattern)

    def _extract_fstring_pattern(self, node: ast.JoinedStr) -> Optional[str]:
        parts = []
        has_var = False
        for value in node.values:
            if isinstance(value, ast.Constant):
                parts.append(str(value.value))
            elif isinstance(value, ast.FormattedValue):
                parts.append("*")
                has_var = True
        return "".join(parts) if has_var else None

    def visit_Call(self, node: ast.Call) -> None:
        self.generic_visit(node)
        if self._current_function_qname and _reads_locals_dynamically(node):
            self.dynamic_local_functions.add(self._current_function_qname)
        callee = self._resolve_callee_fqname(node.func)
        self._note_module_loading_call(node, callee)
        if callee and not self.current_function_scope and self.cls is None:
            self.top_level_refs.add(callee)
            self._credit_module_call_imports(callee)
        if callee:
            self._record_module_call_args(callee, node)
            for index, arg in enumerate(node.args):
                arg_type = self._get_expr_type(arg)
                if arg_type:
                    self.call_arg_types[callee].append(
                        (self._current_function_qname or "", index, arg_type)
                    )
            for keyword in node.keywords:
                if not keyword.arg:
                    continue
                arg_type = self._get_expr_type(keyword.value)
                if arg_type:
                    self.call_arg_types[callee].append(
                        (self._current_function_qname or "", keyword.arg, arg_type)
                    )

        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "__subclasses__"
            and not node.args
        ):
            base = self._resolve_callee_fqname(node.func.value)
            if base:
                self.pattern_tracker.discovered_subclass_bases.add(
                    (
                        base,
                        self._current_function_qname or "",
                        self.mod,
                        node.lineno,
                        "subclasses",
                        "",
                    )
                )

        if isinstance(node.func, ast.Name) and node.func.id == "NewType":
            if (
                node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                self.type_alias_names.add(node.args[0].value)

        if callee in {"typing.cast", "typing_extensions.cast"} and node.args:
            first_arg = node.args[0]
            annotation_str = self._annotation_string_value(first_arg)
            if annotation_str is not None:
                self.visit_string_annotation(annotation_str)

        if callee in _TYPE_VARIABLE_FACTORIES:
            type_arguments = list(node.args[1:])
            for keyword in node.keywords:
                if keyword.arg in {"bound", "default"}:
                    type_arguments.append(keyword.value)
            for type_argument in type_arguments:
                annotation_str = self._annotation_string_value(type_argument)
                if annotation_str is not None:
                    self.visit_string_annotation(annotation_str)

        if (
            isinstance(node.func, ast.Name)
            and node.func.id in ("getattr", "hasattr", "setattr", "delattr")
            and len(node.args) >= 2
        ):
            attr_name = None

            if isinstance(node.args[1], ast.Name) and self.local_constants:
                attr_name = self.local_constants[-1].get(node.args[1].id)

            if not attr_name:
                attr_name = extract_constant_string(node.args[1])

            if node.func.id in {"setattr", "delattr"}:
                self._attribute_writes.add(attr_name or "*")
            if attr_name:
                self.add_ref(attr_name)

                if isinstance(node.args[0], ast.Name):
                    module_name = node.args[0].id
                    if module_name != "self":
                        qualified_name = f"{self.qual(module_name)}.{attr_name}"
                        self.add_ref(qualified_name)

            else:
                fstring_pattern = self._dynamic_name_pattern(node.args[1])
                if (
                    not fstring_pattern
                    and isinstance(node.args[1], ast.Name)
                    and self.local_constants
                ):
                    val = self.local_constants[-1].get(node.args[1].id)
                    if val:
                        self.pattern_tracker.known_refs.add(val)
                    elif node.func.id in ("getattr", "hasattr"):
                        self.pattern_tracker.opaque_member_lookup = True
                elif not fstring_pattern and node.func.id in ("getattr", "hasattr"):
                    self.pattern_tracker.opaque_member_lookup = True

                if not fstring_pattern and node.func.id in ("getattr", "hasattr"):
                    self._note_opaque_member_lookup(node.args[0], node.args[1])

                if fstring_pattern:
                    self.pattern_tracker.add_pattern_ref(
                        fstring_pattern, 70, source_module=self.mod
                    )
                    owner = self._reflection_class_owner(
                        node.args[0]
                    ) or self._receiver_class(node.args[0])
                    if owner:
                        # Dispatch on self/cls (or a receiver of a declared
                        # class) also reaches subclass members elsewhere.
                        self.pattern_tracker.add_class_pattern_ref(
                            fstring_pattern, 70, owner
                        )

        elif isinstance(node.func, ast.Name) and node.func.id in ("globals", "locals"):
            parent = getattr(node, "parent", None)
            if isinstance(parent, ast.Subscript):
                if isinstance(parent.slice, ast.Constant) and isinstance(
                    parent.slice.value, str
                ):
                    func_name = parent.slice.value
                    self.add_ref(func_name)
                    self.add_ref(f"{self.mod}.{func_name}")
                elif isinstance(parent.slice, ast.JoinedStr):
                    pattern = self._extract_fstring_pattern(parent.slice)
                    if pattern:
                        self.pattern_tracker.add_pattern_ref(
                            pattern, 70, source_module=self.mod
                        )

        elif isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
            root_mod = ""
            if self.mod:
                root_mod = self.mod.split(".")[0]
            self.dyn.add(root_mod)

        elif (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "import_module"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in ("importlib", "__import__")
        ):
            if node.args:
                arg = node.args[0]
                mod_name = extract_constant_string(arg)
                if mod_name:
                    root = mod_name.split(".")[0]
                    self.dyn.add(root)
                elif isinstance(arg, ast.JoinedStr):
                    pattern = self._extract_fstring_pattern(arg)
                    if pattern:
                        static_prefix = pattern.split("*")[0]
                        if static_prefix and "." in static_prefix:
                            root = static_prefix.split(".")[0]
                            self.dyn.add(root)
                        self.pattern_tracker.add_pattern_ref(
                            pattern, 60, source_module=self.mod
                        )

        elif id(node) in self._filtered_reflection_calls:
            # A name filter (``startswith``) already scoped this reflection.
            pass

        elif (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "getmembers"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "inspect"
            and node.args
        ):
            self._handle_inspect_getmembers(node.args[0])

        elif (
            isinstance(node.func, ast.Name)
            and node.func.id == "getmembers"
            and "inspect" in self.alias.get("getmembers", "")
            and node.args
        ):
            self._handle_inspect_getmembers(node.args[0])

        elif isinstance(node.func, ast.Name) and node.func.id == "dir":
            self._handle_dir_call(node)

        elif isinstance(node.func, ast.Name) and node.func.id == "vars" and node.args:
            self._handle_vars_call(node)

        elif (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Call)
            and isinstance(node.func.value.func, ast.Name)
            and node.func.value.func.id == "super"
        ):
            method_name = node.func.attr
            if self.cls:
                owner = f"{self.mod}.{self.cls}" if self.mod else self.cls
                self.add_ref(f"{owner}.{method_name}")

                class_qname = f"{self.mod}.{self.cls}" if self.mod else self.cls
                for base_qname in self.class_bases.get(class_qname, []):
                    self.add_ref(f"{base_qname}.{method_name}")

    def _handle_inspect_getmembers(self, arg: ast.AST) -> None:
        if isinstance(arg, ast.Name):
            name = arg.id
            if name in ("self", "cls"):
                if self.cls:
                    if self.mod:
                        owner = f"{self.mod}.{self.cls}"
                    else:
                        owner = self.cls
                    self._pending_member_signals.append((owner, "inspect_getmembers"))
            elif name[0].isupper():
                qname = self.qual(name)
                self._pending_member_signals.append((qname, "inspect_getmembers"))
            else:
                root_mod = self.mod.split(".")[0] if self.mod else ""
                if root_mod:
                    self.dyn.add(root_mod)

    def _handle_dir_call(self, node: ast.Call) -> None:
        if not node.args:
            if self.mod:
                root_mod = self.mod.split(".")[0]
            else:
                root_mod = ""
            if root_mod:
                self.dyn.add(root_mod)
            return

        arg = node.args[0]
        if isinstance(arg, ast.Name):
            name = arg.id
            if name in ("self", "cls"):
                if self.cls:
                    if self.mod:
                        owner = f"{self.mod}.{self.cls}"
                    else:
                        owner = self.cls
                    self._pending_member_signals.append((owner, "dir_self"))
            elif name[0].isupper():
                qname = self.qual(name)
                self._pending_member_signals.append((qname, "dir_class"))

    def _handle_vars_call(self, node: ast.Call) -> None:
        owner = self._class_dictionary_owner(node.args[0])
        if owner:
            self._pending_member_signals.append((owner, "vars_class"))

    def _class_dictionary_owner(self, subject: ast.AST) -> Optional[str]:
        if isinstance(subject, ast.Name):
            if subject.id == "self":
                return None
            if subject.id[:1].isupper():
                return self.qual(subject.id)
        return self._reflection_class_owner(subject)

    def _is_function_parameter_name(self, name: str) -> bool:
        if any(param == name for param, _ in self.current_function_params):
            return True
        return any(
            param == name
            for outer in self._param_stack
            for param, _ in outer
        )

    def _note_opaque_member_lookup(self, target: ast.AST, key_expr: ast.AST) -> None:
        owner = self._reflection_class_owner(target) or self._receiver_class(target)
        if not owner:
            return
        if isinstance(key_expr, ast.Name) and self._is_function_parameter_name(
            key_expr.id
        ):
            self._pending_member_signals.append((owner, "getattr_self"))
        elif owner not in self._filtered_reflection_owners:
            self._pending_member_signals.append((owner, "getattr_self"))

    # Reflection over attribute names ------------------------------------

    def _class_owner(self) -> Optional[str]:
        if not self.cls:
            return None
        return f"{self.mod}.{self.cls}" if self.mod else self.cls

    def _reflection_class_owner(self, subject: ast.AST) -> Optional[str]:
        """The class whose members ``subject`` exposes, when it names one."""
        if isinstance(subject, ast.Name):
            if subject.id in ("self", "cls"):
                return self._class_owner()
            return None
        if (
            isinstance(subject, ast.Attribute)
            and subject.attr == "__class__"
            and isinstance(subject.value, ast.Name)
            and subject.value.id == "self"
        ):
            return self._class_owner()
        if (
            isinstance(subject, ast.Call)
            and isinstance(subject.func, ast.Name)
            and subject.func.id == "type"
            and len(subject.args) == 1
            and isinstance(subject.args[0], ast.Name)
            and subject.args[0].id in ("self", "cls")
        ):
            return self._class_owner()
        return None

    def _reflection_source(self, node: ast.AST):
        """Return (subject, yields_pairs, call) when ``node`` lists names of subject.

        Covers ``dir(x)``, ``vars(x)``, ``x.__dict__`` (and their ``keys()`` or
        ``items()``) and ``inspect.getmembers(x)``, optionally wrapped in
        ``sorted()``/``list()``.
        """
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            func = node.func.id
            if func in ("dir", "vars") and len(node.args) == 1 and not node.keywords:
                return node.args[0], False, node
            if func in _SEQUENCE_WRAPPERS and len(node.args) == 1:
                return self._reflection_source(node.args[0])
            if (
                func == "getmembers"
                and "inspect" in self.alias.get("getmembers", "")
                and node.args
            ):
                return node.args[0], True, node
            return None
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if (
                node.func.attr == "getmembers"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "inspect"
                and node.args
            ):
                return node.args[0], True, node
            if node.func.attr in ("keys", "items", "values") and not node.args:
                inner = node.func.value
                namespace = None
                if isinstance(inner, ast.Attribute) and inner.attr == "__dict__":
                    namespace = inner.value
                elif (
                    isinstance(inner, ast.Call)
                    and isinstance(inner.func, ast.Name)
                    and inner.func.id == "vars"
                    and len(inner.args) == 1
                ):
                    namespace = inner.args[0]
                if namespace is not None:
                    return namespace, node.func.attr == "items", node
            return None
        if isinstance(node, ast.Attribute) and node.attr == "__dict__":
            return node.value, False, node
        return None

    @staticmethod
    def _reflection_name_var(target: ast.AST, yields_pairs: bool) -> Optional[str]:
        if yields_pairs:
            if (
                isinstance(target, (ast.Tuple, ast.List))
                and target.elts
                and isinstance(target.elts[0], ast.Name)
            ):
                return target.elts[0].id
            return None
        return target.id if isinstance(target, ast.Name) else None

    @staticmethod
    def _loop_filter_tests(body: list) -> list:
        """Conditions that select which names a loop body handles."""
        tests = []
        for stmt in body:
            if not isinstance(stmt, ast.If):
                continue
            test = stmt.test
            if (
                isinstance(test, ast.UnaryOp)
                and isinstance(test.op, ast.Not)
                and stmt.body
                and isinstance(stmt.body[0], ast.Continue)
            ):
                # ``if not name.startswith(p): continue`` keeps only ``p*``.
                tests.append(test.operand)
            elif not (isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not)):
                tests.append(test)
        return tests

    def _string_spec(self, node: ast.AST):
        value = extract_constant_string(node)
        if value is not None:
            return ("const", value)
        if isinstance(node, ast.Name):
            if self.local_constants and node.id in self.local_constants[-1]:
                return ("const", self.local_constants[-1][node.id])
            return ("module", node.id)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            owner = self._reflection_class_owner(node.value)
            if owner is None and node.value.id[:1].isupper():
                owner = self.qual(node.value.id)
            if owner:
                return ("class_attr", owner, node.attr)
        return None

    def _name_filter_specs(self, test: ast.AST, var: str):
        """(method, spec) pairs restricting ``var``, or None if ``test`` doesn't."""
        if isinstance(test, ast.BoolOp):
            parts = [self._name_filter_specs(value, var) for value in test.values]
            if isinstance(test.op, ast.And):
                return next((part for part in parts if part), None)
            if parts and all(parts):
                return [spec for part in parts for spec in part]
            return None
        if not (
            isinstance(test, ast.Call)
            and isinstance(test.func, ast.Attribute)
            and test.func.attr in ("startswith", "endswith")
            and isinstance(test.func.value, ast.Name)
            and test.func.value.id == var
            and len(test.args) == 1
            and not test.keywords
        ):
            return None
        arg = test.args[0]
        values = arg.elts if isinstance(arg, ast.Tuple) else [arg]
        specs = []
        for value in values:
            spec = self._string_spec(value)
            if spec is None:
                return None
            specs.append((test.func.attr, spec))
        return specs or None

    def _resolve_string_spec(self, spec) -> Optional[str]:
        kind = spec[0]
        if kind == "const":
            return spec[1]
        if kind == "module":
            return self._module_str_constants.get(spec[1])
        if kind == "class_attr":
            owner, attr = spec[1], spec[2]
            seen = set()
            stack = [owner]
            while stack:
                current = stack.pop()
                if current in seen:
                    continue
                seen.add(current)
                value = self._class_str_constants.get((current, attr))
                if value is not None:
                    return value
                stack.extend(self.class_bases.get(current, ()))
        return None

    def _resolve_name_filter(self, specs) -> Optional[set]:
        """Wildcard patterns for name filters; None when one cannot be resolved."""
        if not specs:
            return None
        patterns = set()
        for method, spec in specs:
            value = self._resolve_string_spec(spec)
            if not value or "*" in value:
                return None
            pattern = f"{value}*" if method == "startswith" else f"*{value}"
            if not is_specific_name_pattern(pattern):
                return None
            patterns.add(pattern)
        return patterns

    def _issubclass_bases(self, nodes) -> set:
        bases = set()
        for root in nodes:
            if not isinstance(root, ast.AST):
                continue
            for sub in ast.walk(root):
                if not (
                    isinstance(sub, ast.Call)
                    and isinstance(sub.func, ast.Name)
                    and sub.func.id == "issubclass"
                    and len(sub.args) == 2
                ):
                    continue
                arg = sub.args[1]
                for candidate in arg.elts if isinstance(arg, ast.Tuple) else [arg]:
                    qualified = self._resolve_callee_fqname(candidate)
                    if qualified:
                        bases.add(qualified)
        return bases

    def _record_scope_string_constant(self, targets, value) -> None:
        if value is None or self.current_function_scope:
            return
        owner = self._class_owner()
        for target in targets:
            if not isinstance(target, ast.Name):
                continue
            if owner:
                self._class_str_constants[(owner, target.id)] = value
            else:
                self._module_str_constants[target.id] = value

    def _reflected_parameter_index(self, name: str) -> Optional[int]:
        """Positional index of ``name`` in the enclosing module-level function."""
        if self.cls or len(self._function_node_stack) != 1:
            return None
        function = self._function_node_stack[-1]
        positional = [*function.args.posonlyargs, *function.args.args]
        for index, arg in enumerate(positional):
            if arg.arg == name:
                return index
        return None

    def _note_attribute_reflection(self, iter_node, target, tests, body) -> None:
        source = self._reflection_source(iter_node)
        if source is None:
            return
        subject, yields_pairs, call = source
        var = self._reflection_name_var(target, yields_pairs)
        specs = None
        if var is not None:
            for test in tests:
                specs = self._name_filter_specs(test, var)
                if specs:
                    break

        owner = self._reflection_class_owner(subject)
        if owner is None and isinstance(subject, ast.Name) and subject.id[:1].isupper():
            owner = self.alias.get(subject.id, self.qual(subject.id))
        if owner is not None:
            if specs:
                if yields_pairs:
                    signal = "inspect_getmembers"
                elif self._reflection_class_owner(subject):
                    signal = "dir_self"
                else:
                    signal = "dir_class"
                self._pending_class_reflections.append((owner, specs, signal))
                self._filtered_reflection_calls.add(id(call))
                self._filtered_reflection_owners.add(owner)
            return

        if not isinstance(subject, ast.Name):
            return
        bases = self._issubclass_bases(body)
        index = self._reflected_parameter_index(subject.id)
        if index is not None and self._current_function_qname:
            self._pending_module_reflections.append(
                (self._current_function_qname, index, specs, bases)
            )
        elif subject.id in self.alias:
            self._pending_module_reflections.append(
                (self.alias[subject.id], None, specs, bases)
            )
        if bases and subject.id not in self.alias:
            for base in bases:
                self.pattern_tracker.discovered_subclass_bases.add(
                    (
                        base,
                        self._current_function_qname or "",
                        self.mod,
                        getattr(iter_node, "lineno", 0),
                        "members",
                        subject.id,
                    )
                )

    def _record_module_call_args(self, callee: str, node: ast.Call) -> None:
        """Remember imported module-like names passed to calls.

        A function that reflects over a parameter (``dir(module)``) reaches the
        members of whichever module a caller passes it.
        """
        for index, arg in enumerate(node.args):
            if not isinstance(arg, ast.Name):
                continue
            target = self.alias.get(arg.id)
            if not target or not target.rsplit(".", 1)[-1][:1].islower():
                continue
            if self.local_var_maps and arg.id in self.local_var_maps[-1]:
                continue
            self.pattern_tracker.module_call_args.add((callee, index, target))

    def _apply_reflection_facts(self) -> None:
        defs_by_owner: dict[str, list[Definition]] | None = None
        if self._pending_class_reflections:
            defs_by_owner = {}
            for defn in self.defs:
                defs_by_owner.setdefault(defn.name.rsplit(".", 1)[0], []).append(defn)

        for owner, specs, signal in self._pending_class_reflections:
            patterns = self._resolve_name_filter(specs)
            if not patterns:
                self._pending_member_signals.append((owner, signal))
                continue
            regexes = [_compile_name_glob(pattern) for pattern in patterns]
            for pattern in patterns:
                self.pattern_tracker.add_class_pattern_ref(pattern, 70, owner)
            for defn in defs_by_owner.get(owner, ()):
                if any(regex.match(defn.simple_name) for regex in regexes):
                    if signal not in defn.dynamic_signals:
                        defn.dynamic_signals.append(signal)

        for owner, signal in self._pending_member_signals:
            for defn in self.defs:
                if (
                    defn.name.rsplit(".", 1)[0] == owner
                    and (signal != "getattr_self" or defn.type == "variable")
                    and signal not in defn.dynamic_signals
                ):
                    defn.dynamic_signals.append(signal)

        for target, index, specs, bases in self._pending_module_reflections:
            patterns = self._resolve_name_filter(specs) or set()
            name_filter = (frozenset(bases), frozenset(patterns))
            if index is None:
                self.pattern_tracker.reflected_modules.add((target, name_filter))
            else:
                self.pattern_tracker.reflective_params.setdefault(
                    (target, index), set()
                ).add(name_filter)

        self._pending_class_reflections = []
        self._pending_member_signals = []
        self._pending_module_reflections = []

    def _annotated_class(self, annotation: ast.AST) -> Optional[str]:
        """Qualified class a plain or optional annotation names."""
        if isinstance(annotation, ast.BinOp) and isinstance(annotation.op, ast.BitOr):
            sides = [
                side
                for side in (annotation.left, annotation.right)
                if not (isinstance(side, ast.Constant) and side.value is None)
            ]
            return self._annotated_class(sides[0]) if len(sides) == 1 else None
        if isinstance(annotation, ast.Subscript):
            base = self._annotation_to_string(annotation.value) or ""
            if base.rsplit(".", 1)[-1] == "Optional":
                return self._annotated_class(annotation.slice)
            return None
        if not isinstance(annotation, (ast.Name, ast.Attribute)):
            return None
        qualified = self._resolve_callee_fqname(annotation)
        if not qualified or not qualified.rsplit(".", 1)[-1][:1].isupper():
            return None
        return qualified

    def _iterable_element_class(self, annotation: ast.AST) -> Optional[str]:
        if not isinstance(annotation, ast.Subscript):
            return None
        base = self._annotation_to_string(annotation.value) or ""
        if base.rsplit(".", 1)[-1] not in _ITERABLE_ANNOTATIONS:
            return None
        element = annotation.slice
        if isinstance(element, ast.Tuple):
            if not element.elts:
                return None
            element = element.elts[0]
        return self._annotated_class(element)

    def _note_loop_element_type(self, iter_node: ast.AST, target: ast.AST) -> None:
        if not isinstance(target, ast.Name) or not isinstance(iter_node, ast.Call):
            return
        if not isinstance(iter_node.func, ast.Name):
            return
        callee = self.qual(iter_node.func.id)
        annotation = self._iterable_return_annotations.get(callee)
        key = (self._current_function_qname or "", target.id)
        element = self._iterable_element_class(annotation) if annotation else None
        if element:
            self._receiver_types[key] = element
        else:
            self._receiver_types.pop(key, None)

    def _receiver_class(self, receiver: ast.AST) -> Optional[str]:
        if not isinstance(receiver, ast.Name):
            return None
        return self._receiver_types.get(
            (self._current_function_qname or "", receiver.id)
        )

    def _dynamic_name_pattern(
        self, node: ast.AST, *, lookup_names: bool = True
    ) -> Optional[str]:
        """Wildcard pattern for an attribute name computed from literals.

        ``f"handle_{x}"``, ``"handle_" + x``, ``"handle_%s" % x`` and
        ``"handle_{}".format(x)`` all give ``handle_*``.
        """
        if isinstance(node, ast.JoinedStr):
            return self._extract_fstring_pattern(node)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            parts = []
            has_var = False

            def flatten(part):
                nonlocal has_var
                if isinstance(part, ast.BinOp) and isinstance(part.op, ast.Add):
                    flatten(part.left)
                    flatten(part.right)
                elif isinstance(part, ast.Constant) and isinstance(part.value, str):
                    parts.append(part.value)
                elif isinstance(part, ast.JoinedStr):
                    inner = self._extract_fstring_pattern(part)
                    if inner is None:
                        inner = "".join(
                            str(v.value)
                            for v in part.values
                            if isinstance(v, ast.Constant)
                        )
                    else:
                        has_var = True
                    parts.append(inner)
                else:
                    has_var = True
                    parts.append("*")

            flatten(node)
            if not has_var:
                return None
            return re.sub(r"\*+", "*", "".join(parts))
        if (
            isinstance(node, ast.BinOp)
            and isinstance(node.op, ast.Mod)
            and isinstance(node.left, ast.Constant)
            and isinstance(node.left.value, str)
        ):
            has_var = False

            def conversion(match):
                nonlocal has_var
                if match.group(0) == "%%":
                    return "%"
                has_var = True
                return "*"

            pattern = _PRINTF_CONVERSION_RE.sub(conversion, node.left.value)
            return re.sub(r"\*+", "*", pattern) if has_var else None
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "format"
            and isinstance(node.func.value, ast.Constant)
            and isinstance(node.func.value.value, str)
        ):
            pattern = re.sub(r"\{[^}]*\}", "*", node.func.value.value)
            return pattern if "*" in pattern else None
        if lookup_names and isinstance(node, ast.Name):
            return self._name_patterns.get(
                (self._current_function_qname or "", node.id)
            )
        return None

    def _get_call_type(self, call_node: ast.Call) -> Optional[str]:
        if isinstance(call_node.func, ast.Name):
            name = call_node.func.id
            if name and name[0].isupper():
                return self._closure_import_targets.get(call_node.func) or self.alias.get(
                    name, self.qual(name)
                )
        elif isinstance(call_node.func, ast.Attribute):
            attr = call_node.func.attr
            if attr and attr[0].isupper():
                return self._get_attr_chain(call_node.func)
        return None

    def _get_expr_type(self, expr: ast.expr) -> Optional[str]:
        if isinstance(expr, ast.Call):
            return self._get_call_type(expr)
        if isinstance(expr, ast.Name):
            if self.current_function_scope and self.local_type_maps:
                local_type = self.local_type_maps[-1].get(expr.id)
                if local_type:
                    return local_type
            return self.inferred_types.get(self.qual(expr.id))
        return None

    def _try_infer_types_from_call(self, node: ast.Assign) -> None:
        if not isinstance(node.value, ast.Call):
            return

        call_node = node.value
        if not hasattr(call_node, "func"):
            return

        callee = call_node.func
        fqname = self._resolve_callee_fqname(callee)

        if not fqname:
            return

        for target in node.targets:
            self._mark_target_type(target, fqname)

    def _index_private_methods(self, module: ast.Module) -> None:
        """Leave custom attribute lookup and ambiguous class bindings unresolved."""
        counts = None
        for node in module.body:
            if not isinstance(node, ast.ClassDef):
                continue
            keys = {
                member.name: key
                for member in node.body
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef))
                and (key := namespace_name(node.name, member.name)) != member.name
            }
            if not keys:
                continue
            if counts is None:
                counts = bound_names(module.body).counts
            if counts[node.name] == 1 and _plain_class(node, counts):
                owner = f"{self.mod}.{node.name}" if self.mod else node.name
                self._private_method_keys[owner] = keys

    def _private_attribute_name(self, node: ast.Attribute) -> str | None:
        """Keep the source name only when this lookup uses the declaration key."""
        name = node.attr
        if not self._private_method_keys or not name.startswith("__"):
            return name
        if (
            self.cls
            and isinstance(node.value, ast.Name)
            and node.value.id in {"self", "cls"}
        ):
            return name
        owner = self._get_expr_type(node.value)
        if not owner and isinstance(node.value, ast.Name):
            owner = self.qual(node.value.id)
        if not owner:
            return name
        declared = self._private_method_keys.get(owner, {}).get(name)
        if not declared:
            return name
        lookup = namespace_name(self.cls or "", name)
        if lookup == declared:
            return name
        return lookup if lookup != name else None

    def _resolve_attribute_callee_fqname(
        self, callee: ast.Attribute
    ) -> Optional[str]:
        parts = []
        cur: ast.expr = callee
        while isinstance(cur, ast.Attribute):
            name = self._private_attribute_name(cur)
            if name is None:
                return None
            parts.append(name)
            cur = cur.value
        if not isinstance(cur, ast.Name) or self._is_lambda_param(cur.id):
            return None
        qualified_head = self.qual(cur.id)
        head = self.alias.get(cur.id, qualified_head)
        if self.current_function_scope and self.local_type_maps:
            head = self.local_type_maps[-1].get(cur.id, head)
        head = self.inferred_types.get(qualified_head, head)
        if not head:
            return None
        return ".".join([head, *reversed(parts)])

    def _resolve_callee_fqname(self, callee: ast.expr) -> Optional[str]:
        if isinstance(callee, ast.Name):
            if self._is_lambda_param(callee.id):
                return None
            return self._closure_import_targets.get(callee) or self.alias.get(
                callee.id, self.qual(callee.id)
            )
        if isinstance(callee, ast.Attribute):
            return self._resolve_attribute_callee_fqname(callee)
        return None

    def _mark_target_type(self, target: ast.expr, fqname: str) -> None:
        if isinstance(target, ast.Name):
            if self.current_function_scope and self.local_type_maps:
                self.local_type_maps[-1][target.id] = fqname
            else:
                self.inferred_types[self.qual(target.id)] = fqname
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._mark_target_type(elt, fqname)

    def _track_instance_attr_types(self, node: ast.Assign) -> None:
        if not self.cls:
            return
        if not isinstance(node.value, ast.Call):
            return

        for target in node.targets:
            if not isinstance(target, ast.Attribute):
                continue
            if not isinstance(target.value, ast.Name):
                continue
            if target.value.id != "self":
                continue

            call_func = node.value.func
            class_name = None
            qualified_class = None

            if isinstance(call_func, ast.Name):
                class_name = call_func.id
                if class_name and class_name[0].isupper():
                    qualified_class = self.alias.get(class_name, self.qual(class_name))
            elif isinstance(call_func, ast.Attribute):
                class_name = call_func.attr
                if class_name and class_name[0].isupper():
                    if isinstance(call_func.value, ast.Name):
                        base = call_func.value.id
                        base_resolved = self.alias.get(base, base)
                        qualified_class = f"{base_resolved}.{class_name}"
                    else:
                        qualified_class = self.alias.get(
                            class_name, self.qual(class_name)
                        )

            if qualified_class:
                if self.mod:
                    owner = f"{self.mod}.{self.cls}"
                else:
                    owner = self.cls
                attr_key = f"{owner}.{target.attr}"
                self.instance_attr_types[attr_key] = qualified_class

    def _process_textual_bindings(self, node: ast.Assign) -> None:
        for target in node.targets:
            if not isinstance(target, ast.Name):
                continue
            if target.id != "BINDINGS":
                continue
            if not isinstance(node.value, (ast.List, ast.Tuple)):
                continue

            for elt in node.value.elts:
                action_name = None

                if isinstance(elt, ast.Call):
                    if len(elt.args) >= 2:
                        arg = elt.args[1]
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                            action_name = arg.value
                elif isinstance(elt, (ast.Tuple, ast.List)):
                    if len(elt.elts) >= 2:
                        arg = elt.elts[1]
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                            action_name = arg.value

                if action_name:
                    method_name = f"action_{action_name}"
                    if self.cls:
                        qualified = f"{self.mod}.{self.cls}.{method_name}"
                    else:
                        qualified = f"{self.mod}.{method_name}"
                    self.add_ref(qualified)
                    self.add_ref(method_name)

    def visit_Name(self, node: ast.Name) -> None:
        if not isinstance(node.ctx, ast.Load):
            return

        if self._comprehension_scope_stack:
            for scope in reversed(self._comprehension_scope_stack):
                if node.id in scope:
                    return

        if self.current_function_scope and node.id in self._global_names:
            if not self._is_lambda_param(node.id):
                self._record_explicit_global(node)
            return

        if self._is_lambda_param(node.id):
            return

        if self._in_class_body() and node.id in self._class_bindings[-1]:
            qualified = self._class_bindings[-1][node.id]
            self.first_read_lineno.setdefault(qualified, node.lineno)
            self.add_ref(qualified)
            return

        if self.current_function_params:
            for param_name, param_full_name in self.current_function_params:
                if node.id == param_name:
                    self.first_read_lineno.setdefault(param_full_name, node.lineno)
                    self.add_ref(param_full_name)
                    self._credit_parameter_import_read(node)
                    return

        if self._param_stack:
            for owner in range(len(self._local_import_maps) - 2, -1, -1):
                for param_name, param_full_name in self._param_stack[owner + 1]:
                    if node.id == param_name:
                        self._credit_local_import_read(node, floor=owner)
                        self.first_read_lineno.setdefault(param_full_name, node.lineno)
                        self.add_ref(param_full_name)

                        if self._current_function_qname:
                            self._free_vars[self._current_function_qname].add(node.id)
                        return

        if self.current_function_scope and self.local_var_maps:
            for index in range(len(self.local_var_maps) - 1, -1, -1):
                scope_map = self.local_var_maps[index]
                if node.id in scope_map:
                    fq = scope_map[node.id]
                    if fq not in self._skipped_local_defs:
                        self.first_read_lineno.setdefault(fq, node.lineno)
                        self.add_ref(fq)
                    self._credit_fallback_import_read(node, index)
                    self._credit_rebinding_import_read(node, index)
                    return

        if self._credit_local_import_read(node):
            return

        if self._is_active_type_parameter(node.id):
            return

        if node.id in self._alternative_import_names:
            qualified = self.qual(node.id)
            if self.current_function_scope:
                qualified = node.id
                if self.mod:
                    qualified = f"{self.mod}.{node.id}"
            self.first_read_lineno.setdefault(qualified, node.lineno)
            self.add_ref(qualified)
            if self.current_function_scope:
                self._module_import_loads.append(
                    (
                        node.id,
                        self._current_function_qname or "",
                        node.lineno,
                        tuple(self._module_binding_path),
                    )
                )
            else:
                for target in self._module_import_bindings.get(node.id, ()):
                    self.first_read_lineno.setdefault(target, node.lineno)
                    self.add_ref(target)
            return

        shadowed = self._shadowed_module_aliases.get(node.id)
        if shadowed:
            self.first_read_lineno.setdefault(shadowed, node.lineno)
            self.add_ref(shadowed)
            aliased = self.alias.get(node.id)
            if aliased:
                self.first_read_lineno.setdefault(aliased, node.lineno)
                self.add_ref(aliased)
            return

        qualified = self.qual(node.id)
        self._remember_module_dotted_root_load(node, qualified)
        if not self.current_function_scope and self.cls is None:
            self.top_level_refs.add(qualified)
        elif self.current_function_scope and node.id not in self.alias:
            self._deferred_global_loads.append(
                (node.id, self._current_function_qname, node.lineno)
            )
        self.first_read_lineno.setdefault(qualified, node.lineno)
        self.add_ref(qualified)

        if node.id in DYNAMIC_PATTERNS:
            self.dyn.add(self.mod.split(".")[0])

    def visit_Constant(self, node: ast.Constant) -> None:
        value = node.value
        if not isinstance(value, str) or len(value) > 200:
            return
        # A keyed class-attribute table (a dict literal) is evaluated by finite
        # dispatch, which can prove an entry is never selected; leave those
        # spellings to it. Sequences and method-built values have no such
        # proof and every listed name may be looked up.
        owner = self._class_owner()
        if (
            owner
            and not self.current_function_scope
            and id(node) in self._class_table_constants
        ):
            owner = None
        if owner and value.isidentifier() and not _is_python_keyword(value):
            self.pattern_tracker.class_member_strings.add((owner, value))
        text = value.strip()
        if text.endswith(".py"):
            text = text[:-3].replace("/", ".").replace("\\", ".").strip(".")
        if _MODULE_NAME_STRING.fullmatch(text):
            self._module_name_strings.add(text)

    def _note_module_loading_call(self, node: ast.Call, callee) -> None:
        leaf = ""
        if isinstance(node.func, ast.Name):
            leaf = node.func.id
        elif isinstance(node.func, ast.Attribute):
            leaf = node.func.attr
        if leaf in _PATH_MODULE_LOADERS:
            self._dynamic_module_access = True
            return
        if leaf not in _NAMED_MODULE_LOADERS:
            return
        if leaf == "import_module" and not str(callee or "").endswith(
            "importlib.import_module"
        ) and not isinstance(node.func, ast.Name):
            return
        name = None
        if node.args:
            name = extract_constant_string(node.args[0])
        if not name or name.startswith("."):
            self._dynamic_module_access = True
            return
        self._module_object_refs.add(name)

    def _is_local_binding(self, name: str) -> bool:
        if self._is_lambda_param(name) or self._is_function_parameter_name(name):
            return True
        if not self.current_function_scope:
            return False
        return any(name in scope for scope in self.local_var_maps) or any(
            name in scope for scope in self.local_type_maps
        )

    def _attribute_receiver(self, value: ast.expr) -> tuple[str, str]:
        """Classify what an attribute load reads from.

        ``self``/``cls`` name their class; a module-level name (import, class,
        module variable) keeps its resolved path; literals cannot hold project
        attributes; parameters, locals, calls and subscripts are unknown.
        """
        if isinstance(value, _LITERAL_RECEIVERS):
            return "literal", ""
        parts = []
        current = value
        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        if not isinstance(current, ast.Name):
            return "unknown", ""
        base = current.id
        if base in {"self", "cls"} and self.cls:
            if parts:
                return "unknown", ""
            if self.mod:
                return "self", f"{self.mod}.{self.cls}"
            return "self", self.cls
        if self._is_local_binding(base) or self._is_active_type_parameter(base):
            return "unknown", ""
        parts.append(self.qual(base))
        return "name", ".".join(reversed(parts))

    def visit_Attribute(self, node: ast.Attribute) -> None:
        self.generic_visit(node)

        if not isinstance(node.ctx, ast.Load):
            self._attribute_writes.add(node.attr)
            return

        name = self._private_attribute_name(node)
        if name is None:
            return
        self._used_attr_names.add(name)
        self._used_attr_names_with_context.add(
            (name, self.mod, self.cls or "", node.lineno)
        )
        receiver_kind, receiver = self._attribute_receiver(node.value)
        self._attr_receivers.add((name, receiver_kind, receiver))
        if name == "modules" and receiver_kind == "name" and receiver == "sys":
            self._dynamic_module_access = True
        if name == "__dict__" and id(node) not in self._filtered_reflection_calls:
            dict_owner = self._class_dictionary_owner(node.value)
            if dict_owner:
                self._pending_member_signals.append((dict_owner, "dict_class"))

        if isinstance(node.value, ast.Name):
            base = node.value.id
            if self._is_lambda_param(base):
                return

            param_hit = None
            for param_name, param_full in self.current_function_params:
                if base == param_name:
                    param_hit = (param_name, param_full)
                    break

            if not param_hit and self._param_stack:
                for outer_params in reversed(self._param_stack):
                    for param_name, param_full in outer_params:
                        if base == param_name:
                            param_hit = (param_name, param_full)
                            break
                    if param_hit:
                        break

            if param_hit:
                self.add_ref(param_hit[1])

                param_qname = param_hit[1]
                if param_qname in self.inferred_types:
                    type_name = self.inferred_types[param_qname]
                    self.add_ref(f"{type_name}.{name}")
                    if self._current_function_qname:
                        for index, (_param_name, full_name) in enumerate(
                            self.current_function_params
                        ):
                            if full_name == param_qname:
                                call_arg_index = index
                                if (
                                    self.current_function_params
                                    and self.current_function_params[0][0]
                                    in {"self", "cls"}
                                ):
                                    call_arg_index -= 1
                                if call_arg_index < 0:
                                    break
                                self.param_method_refs[
                                    self._current_function_qname
                                ].append((call_arg_index, type_name, name))
                                self.param_method_refs[
                                    self._current_function_qname
                                ].append((_param_name, type_name, name))
                                break

            if self._is_active_type_parameter(base):
                return

            if self.cls and base in {"self", "cls"}:
                owner = f"{self.mod}.{self.cls}" if self.mod else self.cls
                self.add_ref(f"{owner}.{name}")
                return

            if (
                self.current_function_scope
                and self.local_type_maps
                and self.local_type_maps[-1].get(base)
            ):
                self.add_ref(f"{self.local_type_maps[-1][base]}.{name}")
                return

            if receiver_kind == "name":
                dotted_attr = f"{receiver}.{name}"
                if not self._credit_dotted_attribute(node, dotted_attr):
                    self.add_ref(dotted_attr)
            else:
                self.add_ref(f"{self.qual(base)}.{name}")

        elif isinstance(node.value, ast.Call):
            qualified_class = self._get_call_type(node.value)

            if qualified_class:
                self.add_ref(f"{qualified_class}.{name}")

        elif isinstance(node.value, ast.Attribute):
            if receiver_kind == "name":
                dotted_attr = f"{receiver}.{name}"
                if not self._credit_dotted_attribute(node, dotted_attr):
                    self.add_ref(dotted_attr)
            inner = node.value
            if (
                isinstance(inner.value, ast.Name)
                and inner.value.id == "self"
                and self.cls
            ):
                owner = f"{self.mod}.{self.cls}" if self.mod else self.cls
                attr_key = f"{owner}.{inner.attr}"
                if attr_key in self.instance_attr_types:
                    type_name = self.instance_attr_types[attr_key]
                    self.add_ref(f"{type_name}.{name}")

    def visit_annotation(self, node: Optional[ast.expr]) -> None:
        if node is not None:
            annotation_str = self._annotation_string_value(node)
            if annotation_str is not None:
                self.visit_string_annotation(annotation_str)
            else:
                self.visit(node)
                for forward_reference in _nested_forward_references(
                    node, self._annotation_origin
                ):
                    self.visit_string_annotation(forward_reference)

    def _annotation_origin(self, node: ast.expr) -> str:
        parts = []
        current = node
        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        if not isinstance(current, ast.Name):
            return ""
        parts.append(current.id)
        parts.reverse()
        return self._resolve_alias_prefix(".".join(parts))

    def _annotation_string_value(self, node: ast.expr) -> Optional[str]:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value

        legacy_value = getattr(node, "value", None)
        if isinstance(legacy_value, str):
            return legacy_value

        return None

    def visit_string_annotation(self, annotation_str: str) -> None:
        if not isinstance(annotation_str, str):
            return

        try:
            parsed = ast.parse(annotation_str, mode="eval")
            self.visit_annotation(parsed.body)
        except SyntaxError:
            IGNORE_ANN_TOKENS = {
                "Any",
                "Optional",
                "Union",
                "Literal",
                "Callable",
                "Iterable",
                "Iterator",
                "Sequence",
                "Mapping",
                "MutableMapping",
                "Dict",
                "List",
                "Set",
                "Tuple",
                "Type",
                "Protocol",
                "TypedDict",
                "Self",
                "Final",
                "ClassVar",
                "Annotated",
                "Never",
                "NoReturn",
                "Required",
                "NotRequired",
                "int",
                "str",
                "float",
                "bool",
                "bytes",
                "object",
            }

            for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", annotation_str):
                if tok in IGNORE_ANN_TOKENS:
                    continue
                self.add_ref(self.qual(tok))

    def visit_argument_annotations(self, args: ast.arguments) -> None:
        current_params = self.current_function_params
        self.current_function_params = []
        try:
            for arg in args.args:
                self.visit_annotation(arg.annotation)
            for arg in args.posonlyargs:
                self.visit_annotation(arg.annotation)
            for arg in args.kwonlyargs:
                self.visit_annotation(arg.annotation)
            if args.vararg:
                self.visit_annotation(args.vararg.annotation)
            if args.kwarg:
                self.visit_annotation(args.kwarg.annotation)
        finally:
            self.current_function_params = current_params

    def visit_argument_defaults(self, args: ast.arguments) -> None:
        for default in args.defaults:
            self.visit(default)
        for kw_default in args.kw_defaults:
            if kw_default is not None:
                self.visit(kw_default)

    def visit_arguments(self, args: ast.arguments) -> None:
        self.visit_argument_annotations(args)
        self.visit_argument_defaults(args)

    def _annotation_to_string(self, node: ast.expr) -> Optional[str]:
        if isinstance(node, ast.Name):
            return node.id
        elif isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                return node.value
            return str(node.value)
        elif isinstance(node, ast.Attribute):
            return self._get_attr_chain(node)
        elif isinstance(node, ast.Subscript):
            base = self._annotation_to_string(node.value)
            return base
        return None

    def _get_attr_chain(self, node: ast.expr) -> str:
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(node.id)
        return ".".join(reversed(parts))

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if isinstance(node.value, ast.AST):
            node.value.parent = node
        if isinstance(node.slice, ast.AST):
            node.slice.parent = node

        if (
            isinstance(node.value, ast.Attribute)
            and node.value.attr == "__dict__"
            and isinstance(node.slice, ast.Constant)
            and isinstance(node.slice.value, str)
        ):
            key = node.slice.value
            self.add_ref(key)
            if isinstance(node.value.value, ast.Name):
                base = node.value.value.id
                if base in ("self", "cls") and self.cls:
                    owner = f"{self.mod}.{self.cls}" if self.mod else self.cls
                    self.add_ref(f"{owner}.{key}")

        if (
            isinstance(node.value, ast.Call)
            and isinstance(node.value.func, ast.Name)
            and node.value.func.id == "vars"
            and isinstance(node.slice, ast.Constant)
            and isinstance(node.slice.value, str)
        ):
            key = node.slice.value
            self.add_ref(key)
            if node.value.args and isinstance(node.value.args[0], ast.Name):
                obj_name = node.value.args[0].id
                if obj_name in ("self", "cls") and self.cls:
                    owner = f"{self.mod}.{self.cls}" if self.mod else self.cls
                    self.add_ref(f"{owner}.{key}")
                else:
                    self.add_ref(f"{self.qual(obj_name)}.{key}")

        origin = self._annotation_origin(node.value)
        if origin.startswith(_TYPE_EXPRESSION_MODULES) or origin in _GENERIC_BUILTINS:
            for forward_reference in _nested_forward_references(
                node, self._annotation_origin
            ):
                self.visit_string_annotation(forward_reference)

        self.visit(node.value)
        self.visit(node.slice)

    def visit_Slice(self, node: ast.Slice) -> None:
        if node.lower and isinstance(node.lower, ast.AST):
            node.lower.parent = node
            self.visit(node.lower)
        if node.upper and isinstance(node.upper, ast.AST):
            node.upper.parent = node
            self.visit(node.upper)
        if node.step and isinstance(node.step, ast.AST):
            node.step.parent = node
            self.visit(node.step)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.visit(node.value)
        if isinstance(node.target, ast.Name):
            nm = node.target.id
            var_name = self._compute_variable_name(nm)

            if (
                self._should_skip_variable_def(nm)
                or _is_intentional_discard_name(nm)
            ):
                self._record_skipped_local_binding(nm, var_name)
            else:
                self.add_def(var_name, "variable", node.lineno)
                self._remember_binding(nm, var_name)
            self._note_module_import_binding(nm, None)

    def visit_keyword(self, node: ast.keyword) -> None:
        self.visit(node.value)

    def visit_withitem(self, node: ast.withitem) -> None:
        self.visit(node.context_expr)
        if node.optional_vars:
            self.visit(node.optional_vars)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type:
            self.visit(node.type)

        if node.name:
            var_name = self._compute_variable_name(node.name)
            self.add_def(var_name, "variable", node.lineno)
            self._note_module_import_binding(node.name, None)
            self._remember_binding(node.name, var_name)

        self._visit_stmt_list(node.body)

    def visit(self, node: ast.AST) -> Any:
        node_cls = type(node)
        dispatch = self._visit_dispatch
        handler = dispatch.get(node_cls)
        if handler is None:
            if node_cls not in dispatch:
                handler = getattr(type(self), "visit_" + node_cls.__name__, None)
                dispatch[node_cls] = handler
                if handler is not None:
                    return handler(self, node)
            return self.generic_visit(node)
        return handler(self, node)

    def generic_visit(self, node: ast.AST) -> None:
        visit = self.visit
        skip_tokens = self._is_base_visitor
        for field in node._fields:
            value = getattr(node, field, None)
            if isinstance(value, list):
                for item in value:
                    if isinstance(item, ast.AST):
                        if skip_tokens and isinstance(item, _AST_TOKEN_TYPES):
                            continue
                        item.parent = node
                        visit(item)
            elif isinstance(value, ast.AST):
                if skip_tokens and isinstance(value, _AST_TOKEN_TYPES):
                    continue
                value.parent = node
                visit(value)

    def finalize(self) -> None:
        for defn in self.defs:
            if defn.name in self.call_graph:
                defn.calls = self.call_graph[defn.name]
            if (
                defn.name in self.reverse_call_graph
                and not defn.unread_type_checking_import
            ):
                defn.called_by = self.reverse_call_graph[defn.name]
                defn.called_by_counts = dict(
                    self._reverse_call_counts.get(defn.name, {})
                )

        for class_qname in self.descriptor_classes:
            for defn in self._defs_by_name.get(class_qname, ()):
                defn.is_descriptor = True

        self._apply_reflection_facts()
        self._apply_string_patterns()

    def _apply_string_patterns(self) -> None:
        for pattern in self._string_ref_patterns:
            if not _NAME_PATTERN_RE.fullmatch(pattern) or not is_specific_name_pattern(
                pattern
            ):
                continue
            regex_pattern = re.escape(pattern).replace(r"\*", ".*")
            try:
                regex = re.compile(f"^{regex_pattern}$")
            except re.error:
                continue

            # String patterns are evidence for this file's definitions only.
            for defn in self.defs:
                if regex.match(defn.simple_name):
                    defn.references += 1

    def get_call_graph(self) -> dict[str, set[str]]:
        return dict(self.call_graph)

    def get_reverse_call_graph(self) -> dict[str, set[str]]:
        return dict(self.reverse_call_graph)

    def get_unreachable_from_entries(self, entry_points: set[str]) -> set[str]:
        reachable = set()
        stack = list(entry_points)

        while stack:
            current = stack.pop()
            if current in reachable:
                continue
            reachable.add(current)

            for callee in self.call_graph.get(current, []):
                if callee not in reachable:
                    stack.append(callee)

        all_defs = {d.name for d in self.defs if d.type in ("function", "method")}
        return all_defs - reachable
