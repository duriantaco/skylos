"""Which annotations leave no free text once FastAPI or Pydantic checked them."""

from __future__ import annotations

import ast

from skylos.rules.danger.module_names import FUNCTIONS, ModuleNames, dotted_name

SCALAR = "scalar"
CHOICE = "choice"
ITEMS = "items"  # A list of either, which the handler can still add to.

MAX_TYPE_DEPTH = 8
_PARAMETER_MARKERS = frozenset({"Path", "Query", "Body", "Header", "Cookie", "Form", "File"})
_LITESTAR_PARAMETER_MARKERS = frozenset({"Parameter", "Body"})
_INERT_METADATA = ("annotated_types.", "pydantic.Field", "pydantic.BeforeValidator")

_BUILTIN_SCALARS = frozenset({"int", "float", "bool", "complex"})
_PYDANTIC_SCALARS = frozenset(
    {"PositiveInt", "NegativeInt", "NonNegativeInt", "NonPositiveInt", "StrictInt",
     "PositiveFloat", "NegativeFloat", "NonNegativeFloat", "NonPositiveFloat",
     "StrictFloat", "FiniteFloat", "StrictBool", "UUID1", "UUID3", "UUID4", "UUID5",
     "PastDate", "FutureDate", "AwareDatetime", "NaiveDatetime", "PastDatetime",
     "FutureDatetime"}
)  # fmt: skip
# An IP address is left out: as the host of a request it is the attack itself.
_SCALAR_TYPES = frozenset(
    {"uuid.UUID", "decimal.Decimal", "datetime.date", "datetime.datetime",
     "datetime.time", "datetime.timedelta"}
).union(
    f"{package}.{name}"
    for package in ("pydantic", "pydantic.types")
    for name in _PYDANTIC_SCALARS
)  # fmt: skip
_TYPING_MODULES = frozenset({"typing", "typing_extensions"})
_COLLECTIONS = frozenset({"list", "set", "frozenset", "tuple"})
_TYPING_COLLECTIONS = frozenset({"List", "Set", "FrozenSet", "Tuple", "Sequence"})
_ENUM_BASES = frozenset({"enum.Enum", "enum.StrEnum", "enum.IntEnum"})
_ENUM_HOOKS = frozenset({"_missing_", "__new__", "__init__", "_generate_next_value_"})


def _is_authored(node: ast.AST) -> bool:
    if isinstance(node, ast.Tuple):
        return all(map(_is_authored, node.elts))
    return isinstance(node, ast.Constant) or (
        isinstance(node, ast.Call)
        and not node.args
        and (dotted_name(node.func) or "").rpartition(".")[2] == "auto"
    )


def _keeps_enum_values(statement: ast.AST) -> bool:
    if isinstance(statement, FUNCTIONS):
        return statement.name not in _ENUM_HOOKS
    return not isinstance(statement, ast.Assign) or _is_authored(statement.value)


def _type_arguments(node: ast.Subscript) -> list[ast.AST]:
    return node.slice.elts if isinstance(node.slice, ast.Tuple) else [node.slice]


class CheckedAnnotations:
    def __init__(self, names: ModuleNames) -> None:
        self.names = names

    def kind(self, node: ast.AST, scope: ast.AST, depth: int = 0) -> str | None:
        """What a value of this type is; None when it can still be free text."""
        if depth > MAX_TYPE_DEPTH:
            return None
        if isinstance(node, ast.Constant):
            return SCALAR if node.value is None else None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            return self._all_kinds([node.left, node.right], scope, depth)
        if isinstance(node, ast.Subscript):
            return self._generic_kind(node, scope, depth)
        return self._named_kind(node, scope, depth)

    def _all_kinds(self, nodes, scope: ast.AST, depth: int) -> str | None:
        kinds = {self.kind(node, scope, depth + 1) for node in nodes}
        if None in kinds:
            return None
        return next((kind for kind in (ITEMS, CHOICE, SCALAR) if kind in kinds), None)

    def _named_kind(self, node: ast.AST, scope: ast.AST, depth: int) -> str | None:
        if self._is_scalar(node, scope):
            return SCALAR
        if not isinstance(node, ast.Name):
            return None
        binding = self.names.single_binding(node.id, scope)
        if isinstance(binding, ast.ClassDef):
            return CHOICE if self._is_fixed_enum(binding) else None
        if isinstance(binding, (ast.Assign, ast.AnnAssign)) and binding.value is not None:
            return self.kind(binding.value, binding, depth + 1)
        return None

    def _is_scalar(self, node: ast.AST, scope: ast.AST) -> bool:
        return (
            self._is_builtin(node, scope, _BUILTIN_SCALARS)
            or self.names.qualified(node, scope) in _SCALAR_TYPES
        )

    def _is_builtin(self, node: ast.AST, scope: ast.AST, builtins: frozenset) -> bool:
        name = dotted_name(node)
        return name in builtins and not self.names.bindings(name, scope)

    def typing_name(self, node: ast.AST, scope: ast.AST) -> str | None:
        """``Optional`` for a name that refers to ``typing.Optional``."""
        qualified = self.names.qualified(node, scope) or ""
        package, _, last = qualified.rpartition(".")
        return last if package in _TYPING_MODULES else None

    def _generic_kind(self, node: ast.Subscript, scope: ast.AST, depth: int) -> str | None:
        items = _type_arguments(node)
        name = self.typing_name(node.value, scope)
        if name in _TYPING_COLLECTIONS or self._is_builtin(node.value, scope, _COLLECTIONS):
            return self._items_kind(items, scope, depth)
        if name == "Literal":
            return CHOICE if all(isinstance(i, ast.Constant) for i in items) else None
        if name == "Union":
            return self._all_kinds(items, scope, depth)
        wrapped = self.wrapped_type(node, scope)
        return self.kind(wrapped, scope, depth + 1) if wrapped is not None else None

    def _items_kind(self, items, scope: ast.AST, depth: int) -> str | None:
        typed = [item for item in items if getattr(item, "value", None) is not Ellipsis]
        return ITEMS if self._all_kinds(typed, scope, depth) else None

    def wrapped_type(self, node: ast.AST, scope: ast.AST) -> ast.AST | None:
        """``T`` of ``Optional[T]``, ``T | None`` and ``Annotated[T, ...]``."""
        if isinstance(node, ast.BinOp):
            empty = isinstance(node.right, ast.Constant) and node.right.value is None
            return node.left if empty else None
        if not isinstance(node, ast.Subscript):
            return None
        name = self.typing_name(node.value, scope)
        items = _type_arguments(node)
        if name == "Optional" or (
            name == "Annotated" and all(self._keeps_type(i, scope) for i in items[1:])
        ):
            return items[0]
        return None

    def _keeps_type(self, metadata: ast.AST, scope: ast.AST) -> bool:
        """``Annotated[int, Path(ge=1)]`` stays an int. ``Depends(...)`` takes
        the value from a function, and ``AfterValidator(...)`` can replace it."""
        if not isinstance(metadata, ast.Call):
            return isinstance(metadata, ast.Constant)
        name = self.names.qualified(metadata.func, scope) or ""
        return name.startswith(_INERT_METADATA) or self.is_parameter_marker(metadata, scope)

    def is_parameter_marker(self, call: ast.Call, scope: ast.AST) -> bool:
        """``Query(...)`` and the like, which leave the value to its type."""
        name = self.names.qualified(call.func, scope) or ""
        package, _, last = name.rpartition(".")
        root = package.split(".")[0]
        if root in {"fastapi", "ninja"}:
            return last in _PARAMETER_MARKERS
        if root == "litestar":
            return last in _LITESTAR_PARAMETER_MARKERS
        return False

    def _is_fixed_enum(self, node: ast.ClassDef) -> bool:
        bases = {self.names.qualified(base, node) for base in node.bases}
        return (
            not bases.isdisjoint(_ENUM_BASES)
            and not node.decorator_list
            and not node.keywords
            and all(map(_keeps_enum_values, node.body))
        )
