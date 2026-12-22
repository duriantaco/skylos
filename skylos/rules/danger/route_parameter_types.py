"""Route parameters whose type the framework enforces before the handler runs.

FastAPI answers 422 unless ``k: int`` parses as an integer, and Flask does not
match ``<int:k>`` for other text. Such a value is a number, a UUID, a date or
one of the program's own choices, never text the client wrote.

An annotation alone proves nothing: Flask ignores it, and FastAPI does not check
what a ``Depends(...)`` function returns. A type counts only when every route of
the function enforces it and no code of the module calls the function itself.
"""

from __future__ import annotations

import ast
import re
from functools import cached_property, lru_cache

from skylos.analysis.ast_cache import register_dependent_clear
from skylos.rules.danger.checked_annotations import ITEMS, SCALAR, CheckedAnnotations
from skylos.rules.danger.module_names import FUNCTIONS, ModuleNames, bound_names, dotted_name
from skylos.rules.danger.request_models import RequestModels

_VALIDATING_PACKAGES = frozenset({"fastapi", "ninja"})
_VALIDATING_APPS = frozenset(
    {
        "fastapi.FastAPI",
        "fastapi.applications.FastAPI",
        "fastapi.APIRouter",
        "fastapi.routing.APIRouter",
        "ninja.NinjaAPI",
        "ninja.Router",
    }
)
_LITESTAR_DECORATOR_MODULES = frozenset(
    {"litestar", "litestar.handlers", "litestar.handlers.http_handlers"}
)
_LITESTAR_ROUTE_NAMES = frozenset({"get", "post", "put", "patch", "delete"})
_VALIDATING_ROUTES = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "trace",
     "api_route", "api_operation", "websocket"}
)  # fmt: skip
_CONVERTER_ROUTES = frozenset({"route", "get", "post", "put", "patch", "delete", "websocket"})
_ROUTE_NAMES = _VALIDATING_ROUTES | _CONVERTER_ROUTES
_RULE_CONVERTER = re.compile(r"<\s*(int|float|uuid)\s*(?:\([^<>]*\))?\s*:\s*(\w+)\s*>")
_RULE_PARAMETER = re.compile(r"<(?:[^<>]*:)?\s*(\w+)\s*>")


def _class_bound_names(cls: ast.ClassDef) -> frozenset[str]:
    names: set[str] = set()
    for stmt in cls.body:
        names.update(bound_names(stmt))
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                names.update(bound_names(target))
        elif isinstance(stmt, ast.AnnAssign):
            names.update(bound_names(stmt.target))
    return frozenset(names)


def _has_staticmethod_decorator(func: ast.AST) -> bool:
    for dec in getattr(func, "decorator_list", ()) or ():
        if isinstance(dec, ast.Name) and dec.id == "staticmethod":
            return True
    return False


def _is_super_call(node: ast.AST) -> bool:
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "super"


def _collect_class_self_calls(cls: ast.ClassDef) -> set[str]:
    calls: set[str] = set()
    for node in ast.walk(cls):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        recv = node.func.value
        is_self = isinstance(recv, ast.Name) and recv.id in {"self", "cls"}
        if is_self or _is_super_call(recv):
            calls.add(node.func.attr)
    return calls


@lru_cache(maxsize=8)
def route_parameter_types(module: ast.AST) -> "RouteParameterTypes":
    """The answers for one module, shared by the rules that scan it."""
    return RouteParameterTypes(module)


register_dependent_clear(route_parameter_types.cache_clear)


def _defaults(func) -> dict[str, ast.AST]:
    positional = [*func.args.posonlyargs, *func.args.args]
    values = func.args.defaults
    named = zip(positional[len(positional) - len(values) :], values)
    keyword = zip(func.args.kwonlyargs, func.args.kw_defaults)
    return {arg.arg: value for arg, value in (*named, *keyword) if value is not None}


def _keyword(call: ast.Call, name: str) -> ast.AST | None:
    return next((item.value for item in call.keywords if item.arg == name), None)


def _changed_names(func: ast.AST) -> set[str]:
    """Names that ``func`` assigns, or whose attributes it can assign."""
    changed = set()
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and dotted_name(node.func) in {"setattr", "vars"}:
            changed.update(arg.id for arg in node.args[:1] if isinstance(arg, ast.Name))
        elif isinstance(node, (ast.Name, ast.Attribute)) and not isinstance(
            node.ctx, ast.Load
        ):
            changed.add((dotted_name(node) or "").split(".")[0])
    return changed


class _ModuleFacts:
    def __init__(self, module: ast.AST) -> None:
        self.names = ModuleNames(module)
        self.annotations = CheckedAnnotations(self.names)
        self.models = RequestModels(self.annotations)
        self.called: set[str] = set()
        self.called_attrs: set[str] = set()
        self.called_member_pairs: set[tuple[str, str]] = set()
        self.has_custom_converters = False
        self.imports_validating_framework = False
        self._class_bindings: dict[int, frozenset[str]] = {}
        self._class_self_calls: dict[int, set[str]] = {}
        for node in ast.walk(module):
            self._note(node)

    def _note(self, node: ast.AST) -> None:
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                self.called.add(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                self.called_attrs.add(node.func.attr)
                if isinstance(node.func.value, ast.Name):
                    self.called_member_pairs.add((node.func.value.id, node.func.attr))
        elif isinstance(node, ast.Attribute) and node.attr == "converters":
            self.has_custom_converters = True
        elif isinstance(node, ast.ImportFrom) and not node.level:
            package = (node.module or "").split(".")[0]
            self.imports_validating_framework |= package in _VALIDATING_PACKAGES

    def class_bindings(self, cls: ast.ClassDef) -> frozenset[str]:
        cached = self._class_bindings.get(id(cls))
        if cached is None:
            cached = self._class_bindings[id(cls)] = _class_bound_names(cls)
        return cached

    def method_is_called(self, cls: ast.ClassDef, method_name: str) -> bool:
        if (cls.name, method_name) in self.called_member_pairs:
            return True
        if cls.name in self.called and method_name in self.called_attrs:
            return True
        self_calls = self._class_self_calls.get(id(cls))
        if self_calls is None:
            self_calls = self._class_self_calls[id(cls)] = _collect_class_self_calls(cls)
        return method_name in self_calls


class RouteParameterTypes:
    def __init__(self, module: ast.AST) -> None:
        self._module = module
        self._parameters: dict[int, dict[str, str]] = {}
        self._models: dict[int, dict[str, ast.ClassDef]] = {}

    @cached_property
    def _facts(self) -> _ModuleFacts:
        return _ModuleFacts(self._module)

    def parameters(self, func: ast.AST) -> dict[str, str]:
        """The parameters of ``func`` whose type is enforced, and as what."""
        known = self._parameters.get(id(func))
        if known is None:
            known = self._parameters[id(func)] = self._enforced(func)
        return known

    def scalars(self, func: ast.AST) -> frozenset[str]:
        """The enforced parameters that hold one value, not a list of them."""
        return frozenset(
            name for name, kind in self.parameters(func).items() if kind != ITEMS
        )

    def field(self, func: ast.AST | None, node: ast.Attribute) -> str | None:
        """What ``item.size`` is when ``item`` is a request body that FastAPI
        checked against a model of this module that declares ``size: int``."""
        if not isinstance(func, FUNCTIONS) or not func.decorator_list:
            return None
        name, *path = (dotted_name(node) or "").split(".")
        self.parameters(func)
        model = self._models.get(id(func), {}).get(name)
        return self._facts.models.field_kind(model, path) if model else None

    def response_classes(self, func: ast.AST) -> list[ast.AST | None] | None:
        """The ``response_class`` of each route of a FastAPI or Ninja view, or
        of the app that registers it. None for any other function."""
        routes = self._routes(func)
        if not routes or any(framework != "validating" for framework, _ in routes):
            return None
        return [self._response_class(call) for _, call in routes]

    def _response_class(self, call: ast.Call) -> ast.AST | None:
        own = _keyword(call, "response_class")
        if own is not None:
            return own
        binding = self._facts.names.single_binding(call.func.value.id, call)
        created = getattr(binding, "value", None)
        is_call = isinstance(created, ast.Call)
        return _keyword(created, "default_response_class") if is_call else None

    def converts_only(self, func: ast.AST) -> bool:
        """A Flask or Quart view, which may return ``body, status``."""
        routes = self._routes(func)
        return bool(routes) and all(kind == "converting" for kind, _ in routes)

    def _enforced(self, func: ast.AST) -> dict[str, str]:
        routes = self._routes(func)
        if not routes:
            return {}
        if all(framework in {"validating", "litestar"} for framework, _ in routes):
            self._models[id(func)] = self._request_models(func)
        first, *others = [
            self._validated(func)
            if framework in {"validating", "litestar"}
            else self._converted(call)
            for framework, call in routes
        ]
        return {
            name: kind
            for name, kind in first.items()
            if all(name in other for other in others)
        }

    def _routes(self, func: ast.AST) -> list:
        """The routes of ``func`` when only the framework calls it."""
        if not isinstance(func, FUNCTIONS) or not func.decorator_list:
            return []
        parent = self._facts.names.parent(func)
        if isinstance(parent, ast.ClassDef):
            if self._facts.method_is_called(parent, func.name):
                return []
            owner = parent
        else:
            if func.name in self._facts.called:
                return []
            owner = None
        return [
            found
            for dec in func.decorator_list
            if (found := self._route(dec, func, owner)) is not None
        ]

    def _litestar_route(
        self,
        target: ast.AST,
        call: ast.Call | None,
        func: ast.AST,
        owner: ast.ClassDef | None,
    ):
        root = (dotted_name(target) or "").split(".", 1)[0]
        if owner is not None and root in self._facts.class_bindings(owner):
            return None
        qualified = self._facts.names.qualified(target, func)
        if not qualified:
            return None
        package, _, name = qualified.rpartition(".")
        if package in _LITESTAR_DECORATOR_MODULES and name in _LITESTAR_ROUTE_NAMES:
            return ("litestar", call) if call is not None else ("unknown", None)
        return None

    def _attribute_route(
        self,
        target: ast.Attribute,
        call: ast.Call | None,
        func: ast.AST,
        owner: ast.ClassDef | None,
    ):
        if call is None or not isinstance(target.value, ast.Name):
            return "unknown", None
        if owner is not None and target.value.id in self._facts.class_bindings(owner):
            return "unknown", None
        validates = self._validates(target.value.id, func)
        if validates and target.attr in _VALIDATING_ROUTES:
            return "validating", call
        return ("unknown", None) if validates is None else ("converting", call)

    def _route(
        self,
        decorator: ast.AST,
        func: ast.AST,
        owner: ast.ClassDef | None = None,
    ):
        """``(framework, call)`` of a route decorator. A route whose framework
        is not known enforces nothing."""
        call = decorator if isinstance(decorator, ast.Call) else None
        target = call.func if call else decorator
        litestar = self._litestar_route(target, call, func, owner)
        if litestar is not None:
            return litestar
        if not isinstance(target, ast.Attribute) or target.attr not in _ROUTE_NAMES:
            return None
        return self._attribute_route(target, call, func, owner)

    def _validates(self, router: str, call: ast.Call) -> bool | None:
        """Whether the object that registers the route checks annotations; None
        when this module does not show what the object is."""
        binding = self._facts.names.single_binding(router, call)
        if isinstance(binding, ast.ImportFrom):
            return self._facts.imports_validating_framework
        created = getattr(binding, "value", None)
        if not isinstance(created, ast.Call):
            return None
        made_by = self._facts.names.qualified(created.func, binding)
        return None if made_by is None else made_by in _VALIDATING_APPS

    def _converted(self, call: ast.Call | None) -> dict[str, str]:
        """Flask and Quart: ``@app.route("/users/<int:k>")``."""
        if call is None or self._facts.has_custom_converters:
            return {}
        rules = [keyword.value for keyword in call.keywords if keyword.arg == "rule"]
        rule = getattr(next(iter([*rules, *call.args]), None), "value", None)
        if not isinstance(rule, str):
            return {}
        names = _RULE_PARAMETER.findall(rule)
        return {
            name: SCALAR
            for _, name in _RULE_CONVERTER.findall(rule)
            if names.count(name) == 1
        }

    def _validated(self, func) -> dict[str, str]:
        kinds = {
            argument.arg: self._facts.annotations.kind(argument.annotation, func)
            for argument in self._request_values(func)
        }
        return {name: kind for name, kind in kinds.items() if kind is not None}

    def _request_models(self, func) -> dict[str, ast.ClassDef]:
        changed = _changed_names(func)
        models = {
            argument.arg: self._facts.models.model(argument.annotation, func)
            for argument in self._request_values(func)
            if argument.arg not in changed
        }
        return {name: model for name, model in models.items() if model is not None}

    def _request_values(self, func) -> list[ast.arg]:
        """Annotated parameters with no default, an authored one, or
        ``Query(...)``; not ``Depends(...)``."""
        defaults = _defaults(func)
        positional = [*func.args.posonlyargs, *func.args.args]
        is_method = isinstance(self._facts.names.parent(func), ast.ClassDef)
        if is_method and positional and not _has_staticmethod_decorator(func):
            positional = positional[1:]
        return [
            argument
            for argument in (*positional, *func.args.kwonlyargs)
            if argument.annotation is not None
            and (
                not isinstance(defaults.get(argument.arg), ast.Call)
                or self._facts.annotations.is_parameter_marker(defaults[argument.arg], func)
            )
        ]
