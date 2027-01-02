"""Bind proven Flask/Django registrations without executing project code."""

from __future__ import annotations

import ast
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from skylos.analysis.progress import start_phase
from skylos.deadcode._registration_common import _module_level_statements
from skylos.deadcode.django_framework_liveness import find_django_targets
from skylos.deadcode.django_setting_bindings import collect_setting_bindings
from skylos.deadcode.django_template_liveness import _path_expression
from skylos.deadcode.framework_liveness import (
    _DefinitionIndex,
    _FrameworkScanner,
    _bound_names,
    _eager_nodes,
    _literal_loop,
    _qualified,
)
from skylos.deadcode.python_ast import ParsedPythonFile, parse_python_files
from skylos.deadcode.web_framework_ast import _assigned, _literal, _main_guard

_FLASK_BLUEPRINT_ROUTES = {"route", "get", "post", "put", "patch", "delete"}
_FLASK_PROVIDERS = {
    "flask.app.Flask": "flask.Flask",
    "flask.blueprints.Blueprint": "flask.Blueprint",
}
_FLASK_CALLBACKS = {
    "flask.Flask": {
        "before_request",
        "after_request",
        "teardown_request",
        "teardown_appcontext",
        "context_processor",
        "shell_context_processor",
        "template_filter",
        "template_test",
        "template_global",
        "errorhandler",
        "url_value_preprocessor",
        "url_defaults",
    },
    "flask.Blueprint": {
        *_FLASK_BLUEPRINT_ROUTES,
        "before_request",
        "after_request",
        "teardown_request",
        "before_app_request",
        "after_app_request",
        "teardown_app_request",
        "context_processor",
        "app_context_processor",
        "app_template_filter",
        "app_template_test",
        "app_template_global",
        "errorhandler",
        "app_errorhandler",
        "url_value_preprocessor",
        "app_url_value_preprocessor",
        "url_defaults",
        "app_url_defaults",
    },
    "flask_login.LoginManager": {
        "user_loader",
        "request_loader",
        "unauthorized_handler",
        "needs_refresh_handler",
    },
    "flask_login.login_manager.LoginManager": {
        "user_loader",
        "request_loader",
        "unauthorized_handler",
        "needs_refresh_handler",
    },
}
_FLASK_CALLBACK_METHODS = frozenset().union(*_FLASK_CALLBACKS.values())
_DJANGO_LAUNCHERS = {
    "django.core.wsgi.get_wsgi_application",
    "django.core.asgi.get_asgi_application",
    "django.core.management.execute_from_command_line",
    "django.setup",
}
_DJANGO_APPLICATIONS = {
    "django.core.wsgi.get_wsgi_application",
    "django.core.asgi.get_asgi_application",
}
_EXECUTION_MARKERS = {
    "top_level_execution",
    "framework_root",
    "test_entrypoint",
    "package_entrypoint",
}
# Positional arguments Flask passes to each callback kind (None: all of them,
# for template filters/tests/globals that take the template's arguments).
_FLASK_CALLBACK_ARITY = {
    "user_loader": 1,
    "request_loader": 1,
    "teardown_appcontext": 1,
    "teardown_request": 1,
    "teardown_app_request": 1,
    "after_request": 1,
    "after_app_request": 1,
    "errorhandler": 1,
    "app_errorhandler": 1,
    "register_error_handler": 1,
    "url_value_preprocessor": 2,
    "app_url_value_preprocessor": 2,
    "url_defaults": 2,
    "app_url_defaults": 2,
    "template_filter": None,
    "app_template_filter": None,
    "add_template_filter": None,
    "app_template_test": None,
    "template_test": None,
    "add_template_test": None,
    "template_global": None,
    "app_template_global": None,
    "add_template_global": None,
}
# ``app.teardown_appcontext(close_db)``-style registration: the method name
# and the index of the callback argument.
_FLASK_REGISTRATION_CALLS = {
    "before_request": 0,
    "before_app_request": 0,
    "after_request": 0,
    "after_app_request": 0,
    "teardown_request": 0,
    "teardown_app_request": 0,
    "teardown_appcontext": 0,
    "context_processor": 0,
    "app_context_processor": 0,
    "url_value_preprocessor": 0,
    "url_defaults": 0,
    "register_error_handler": 1,
    "add_template_filter": 0,
    "add_template_test": 0,
    "add_template_global": 0,
}
# ``flask run`` / ``flask --app pkg`` calls a module-level factory with one of
# these names (Flask "Application Discovery"), so its body runs and the
# blueprints it registers are installed.
_FLASK_APP_FACTORY_NAMES = frozenset({"create_app", "make_app"})
_HANDLERS = {
    ast.Import: "_scan_import",
    ast.ImportFrom: "_scan_import",
    ast.If: "_scan_if",
    ast.FunctionDef: "_scan_function",
    ast.AsyncFunctionDef: "_scan_function",
    ast.ClassDef: "_scan_class",
    ast.Assign: "_scan_assignment",
    ast.AnnAssign: "_scan_assignment",
    ast.Expr: "_scan_expression",
    ast.For: "_scan_for",
}


@dataclass
class _ModuleEvidence:
    index: Any
    path: Path
    module: str
    tree: ast.Module
    module_function_calls: dict
    targets: list = field(default_factory=list)
    blueprint_registrations: set[tuple[str, str]] = field(default_factory=set)
    blueprint_callbacks: list = field(default_factory=list)
    blueprint_decorators: list = field(default_factory=list)
    uncertain_blueprints: set[str] = field(default_factory=set)
    possible_flask_setups: set[tuple[str, str]] = field(default_factory=set)
    flask_app_seen: bool = False
    imported_callbacks: list = field(default_factory=list)
    escaped_callback_objects: set = field(default_factory=set)
    callback_objects: set = field(default_factory=set)
    callback_mutations: set = field(default_factory=set)
    classes: dict = field(default_factory=dict)
    settings: set = field(default_factory=set)
    values: dict = field(default_factory=dict)
    value_contexts: dict = field(default_factory=dict)
    routes: list = field(default_factory=list)
    view_overrides: set = field(default_factory=set)
    includes: set = field(default_factory=set)
    imported_modules: set = field(default_factory=set)
    admins: set = field(default_factory=set)
    # ``from x import *`` targets anywhere at module level (also under
    # ``if``/``try``), so a settings package can reach ``settings.base``.
    star_imports: set = field(default_factory=set)
    # Final possible sources of named settings imports and aliases.
    setting_bindings: dict = field(default_factory=dict)
    # UPPER_CASE names assigned at module level, with their values.
    module_settings: dict = field(default_factory=dict)
    # Values added to those names in place (``MIDDLEWARE.append(path)``) at
    # import time, including inside functions the module calls while loading.
    setting_mutations: dict = field(default_factory=dict)
    # AST values may be defined inside an earlier function but applied later.
    setting_mutation_positions: dict = field(default_factory=dict)
    # Final source bindings distinguish a configured class from an earlier
    # declaration that the module has replaced.
    bindings: dict = field(default_factory=dict)
    class_member_overrides: dict = field(default_factory=dict)
    authentication_backend_assignments: list = field(default_factory=list)
    authentication_backend_mutations: list = field(default_factory=list)
    authentication_backend_invalidations: list = field(default_factory=list)
    protocol_methods: set = field(default_factory=set)
    drf_actions: dict = field(default_factory=dict)

    def setting_helpers(self, name):
        """Bodies that can mutate this module's setting, indexed by call site."""
        return {
            position: function.body
            for function in self.tree.body
            if isinstance(function, ast.FunctionDef)
            and function.lineno in self.module_function_calls
            and _uses_global_setting(function, name)
            for position in self.module_function_calls[function.lineno]
        }

    def definition(self, name: str, *, line=None, kind=None):
        candidates = [
            item
            for item in self.index.all_by_name.get(name, ())
            if (line is None or item.line == line)
            and (kind is None or item.type == kind)
        ]
        return candidates[0] if len(candidates) == 1 else None

    def at(self, node: ast.AST, kind: str):
        candidates = [
            item
            for item in self.index.all_by_location.get((self.path, node.lineno), ())
            if item.type == kind and item.simple_name == node.name
        ]
        return candidates[0] if len(candidates) == 1 else None


@dataclass
class _Assignment:
    value: ast.AST
    qualified: str | None
    constructor: str | None
    owner: str | None


class _WebScanner:
    def __init__(
        self,
        index,
        module,
        executed_definitions,
        callback_bindings=False,
        *,
        track_uncertain_blueprints=False,
    ):
        path = index._resolve_path(module.path)
        self.index = index
        self.tree = module.tree
        self.module_function_calls = defaultdict(list)
        self.evidence = _ModuleEvidence(
            index, path, index.modules[path], self.tree, self.module_function_calls
        )
        self.callback_bindings = callback_bindings
        self.track_uncertain_blueprints = track_uncertain_blueprints
        self.path_values = {}
        self.settings_module = None
        self.executed_definitions = executed_definitions
        self._imports = _FrameworkScanner(module, index)._imports

    def collect(self):
        module_bindings = {}
        self.suite(self.tree.body, module_bindings)
        self.evidence.bindings = module_bindings.copy()
        if self.callback_bindings:
            self._collect_callback_mutations(module_bindings)
        self._collect_module_level()
        self._collect_callback_signatures(module_bindings)
        return self.evidence

    def _collect_callback_mutations(self, bindings):
        """Visible provider replacement invalidates only the new callback proofs."""
        changed = self.evidence.callback_mutations
        metadata = {
            "__class__",
            "__dict__",
            "__code__",
            "__globals__",
            "__defaults__",
            "__kwdefaults__",
            "__getattribute__",
            "__setattr__",
            "__new__",
            "__init__",
        }

        def record(name):
            while name.rpartition(".")[2] in metadata:
                name = name.rpartition(".")[0]
            changed.add(name)

        for node in ast.walk(self.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                own = [
                    child
                    for statement in node.body
                    for child in _eager_nodes(statement)
                ]
                declared = {
                    name
                    for child in own
                    if isinstance(child, ast.Global)
                    for name in child.names
                }
                changed.update(
                    self.evidence.module + "." + child.id
                    for child in own
                    if isinstance(child, ast.Name)
                    and isinstance(child.ctx, (ast.Store, ast.Del))
                    and child.id in declared
                )
                # An import's local slot can be replaced by an executed
                # global write without changing the exporting module.
                for name in declared:
                    if any(
                        isinstance(child, ast.Name)
                        and child.id == name
                        and isinstance(child.ctx, (ast.Store, ast.Del))
                        for child in own
                    ):
                        canonical = bindings.get(name)
                        if canonical:
                            record(canonical)
            if isinstance(node, ast.Attribute) and isinstance(
                node.ctx, (ast.Store, ast.Del)
            ):
                value = _qualified(node, bindings)
                if value:
                    record(value)
            if isinstance(node, ast.Subscript) and isinstance(
                node.ctx, (ast.Store, ast.Del)
            ):
                base = node.value
                if (
                    isinstance(base, ast.Call)
                    and isinstance(base.func, ast.Name)
                    and base.func.id in {"globals", "locals"}
                ):
                    changed.add(self.evidence.module)
                elif isinstance(base, ast.Attribute) and base.attr in {
                    "__dict__",
                    "__globals__",
                }:
                    owner = _qualified(base.value, bindings)
                    if owner:
                        member = _literal(node.slice)
                        record(
                            owner + "." + member if isinstance(member, str) else owner
                        )
            if not isinstance(node, ast.Call):
                continue
            leaf = (
                node.func.id
                if isinstance(node.func, ast.Name)
                else getattr(node.func, "attr", None)
            )
            if leaf in {"exec", "eval"}:
                changed.add(self.evidence.module)
            if (
                leaf in {"patch", "setattr", "delattr"}
                and node.args
                and isinstance(_literal(node.args[0]), str)
            ):
                record(_literal(node.args[0]))
            if leaf in {"setattr", "delattr", "object"} and len(node.args) >= 2:
                owner = _qualified(node.args[0], bindings)
                if owner:
                    member = _literal(node.args[1])
                    record(owner + "." + member if isinstance(member, str) else owner)
            if leaf == "update" and isinstance(node.func, ast.Attribute):
                receiver = node.func.value
                if (
                    isinstance(receiver, ast.Call)
                    and isinstance(receiver.func, ast.Name)
                    and receiver.func.id in {"globals", "locals"}
                ):
                    changed.add(self.evidence.module)

    def _collect_callback_signatures(self, module_bindings):
        """Flask fixes the signature of any function registered as a callback,
        wherever the registration call is (``init_app(app)`` included)."""
        if "flask" in self.index.shadowed or not self._module_imports_flask():
            return
        for call in ast.walk(self.tree):
            if not isinstance(call, ast.Call) or not isinstance(
                call.func, ast.Attribute
            ):
                continue
            position = _FLASK_REGISTRATION_CALLS.get(call.func.attr)
            if position is None or len(call.args) <= position:
                continue
            argument = call.args[position]
            if not isinstance(argument, ast.Name):
                continue
            target = module_bindings.get(argument.id)
            definition = (
                self.evidence.definition(target, kind="function") if target else None
            )
            if definition is not None:
                self._flask_signature(definition, call.func.attr)

    def _collect_module_level(self):
        for statement in _possible_module_statements(self.tree.body):
            if _authentication_backend_invalidates(statement):
                self.evidence.authentication_backend_invalidations.append(
                    (statement.lineno, statement.col_offset)
                )
            for value in _authentication_backend_mutations(statement):
                self.evidence.authentication_backend_mutations.append(
                    (value, (statement.lineno, statement.col_offset))
                )
            targets, value = _assigned(statement)
            if value is not None and any(
                isinstance(target, ast.Name) and target.id == "AUTHENTICATION_BACKENDS"
                for target in targets
            ):
                self.evidence.authentication_backend_assignments.append(value)
        package = self.evidence.module
        if self.evidence.path.name != "__init__.py":
            package = package.rpartition(".")[0]
        for statement in _possible_module_statements(self.tree.body):
            if isinstance(statement, ast.ImportFrom):
                if any(alias.name == "*" for alias in statement.names):
                    target = _resolve_from_module(statement, package)
                    if target:
                        self.evidence.star_imports.add(target)
                    continue
                continue
            for name, value in _setting_mutations(statement):
                self.evidence.setting_mutations.setdefault(name, []).append(value)
                self.evidence.setting_mutation_positions.setdefault(
                    id(value), []
                ).append((statement.lineno, statement.col_offset))
            targets, value = _assigned(statement)
            if value is None:
                continue
            for target in targets:
                if isinstance(target, ast.Name) and target.id.isupper():
                    self.evidence.module_settings.setdefault(target.id, []).append(
                        value
                    )
        self.evidence.setting_bindings = collect_setting_bindings(
            self.tree.body, self.evidence.module, package, _resolve_from_module
        )
        self._collect_import_time_setting_mutations()

    def _collect_import_time_setting_mutations(self):
        """Mutations inside module functions the module calls while loading
        (``HEADER = _parse_remote_user_settings()``)."""
        for statement in self.tree.body:
            if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if statement.lineno in self.module_function_calls and _uses_global_setting(
                statement, "AUTHENTICATION_BACKENDS"
            ):
                for node in _possible_module_statements(statement.body):
                    if _authentication_backend_invalidates(node):
                        self.evidence.authentication_backend_invalidations.extend(
                            self.module_function_calls[statement.lineno]
                        )
                    for value in _authentication_backend_mutations(node):
                        for position in self.module_function_calls[statement.lineno]:
                            self.evidence.authentication_backend_mutations.append(
                                (value, position)
                            )
            positions = self.module_function_calls.get(statement.lineno, ())
            if not positions:
                continue
            module_names = set(self.evidence.module_settings) | {
                name
                for node in ast.walk(statement)
                if isinstance(node, ast.Global)
                for name in node.names
            }
            for node in _possible_module_statements(statement.body):
                for name, value in _setting_mutations(node):
                    if name in module_names and _uses_global_setting(statement, name):
                        self.evidence.setting_mutations.setdefault(name, []).append(
                            value
                        )
                        self.evidence.setting_mutation_positions.setdefault(
                            id(value), []
                        ).extend(positions)

    def suite(self, statements, bindings, *, owner=None):
        for statement in statements:
            if not self._statement(statement, bindings, owner):
                return

    def _statement(self, statement, bindings, owner):
        if isinstance(statement, (ast.Return, ast.Raise)):
            if isinstance(statement, ast.Return) and statement.value is not None:
                self._calls(statement.value, bindings)
                self._record_blueprint_uses(statement.value, bindings)
            return False
        handler = getattr(self, _HANDLERS.get(type(statement), "_invalidate"))
        handler(statement, bindings, owner)
        return True

    def _invalidate(self, statement, bindings, _owner):
        self._class_member_overrides(statement, bindings)
        self._record_blueprint_uses(statement, bindings)
        for name in _bound_names(statement):
            bindings[name] = None

    def _record_blueprint_uses(self, node, bindings):
        if self.track_uncertain_blueprints:
            for value in _eager_nodes(node):
                if isinstance(value, (ast.Name, ast.Attribute)) and isinstance(
                    value.ctx, ast.Load
                ):
                    qualified = _qualified(value, bindings)
                    if qualified:
                        self.evidence.uncertain_blueprints.add(qualified)

    def _class_member_overrides(self, statement, bindings):
        for node in _eager_nodes(statement):
            if isinstance(node, ast.Attribute) and isinstance(
                node.ctx, (ast.Store, ast.Del)
            ):
                name = _qualified(node, bindings)
                if name is not None:
                    self.evidence.class_member_overrides[name] = statement
            elif isinstance(node, ast.Call) and len(node.args) >= 2:
                function = _qualified(node.func, bindings)
                builtin = (
                    isinstance(node.func, ast.Name)
                    and node.func.id in {"setattr", "delattr"}
                    and node.func.id not in bindings
                )
                if not builtin and function not in {
                    "builtins.setattr",
                    "builtins.delattr",
                }:
                    continue
                if function in self.evidence.class_member_overrides:
                    continue
                owner = _qualified(node.args[0], bindings)
                if owner is None:
                    continue
                member = _literal(node.args[1])
                if isinstance(member, str):
                    self.evidence.class_member_overrides[owner + "." + member] = (
                        statement
                    )
                else:
                    self.evidence.class_member_overrides[owner] = statement

    def _scan_import(self, statement, bindings, _owner):
        self._imports(statement, bindings)
        for alias in statement.names:
            target = (
                alias.name
                if isinstance(statement, ast.Import)
                else bindings.get(alias.asname or alias.name)
            )
            if target:
                self.evidence.imported_modules.add(target)
                if isinstance(statement, ast.ImportFrom):
                    self.evidence.imported_modules.add(target.rpartition(".")[0])

    def _scan_if(self, statement, bindings, owner):
        if isinstance(statement.test, ast.Constant):
            selected = statement.body if statement.test.value else statement.orelse
            self.suite(selected, bindings, owner=owner)
        elif owner is None and _main_guard(statement.test):
            self.suite(statement.body, bindings, owner=owner)
        else:
            self._invalidate(statement, bindings, owner)

    def _scan_function(self, statement, bindings, _owner):
        definition = self.evidence.at(statement, "function")
        if self.callback_bindings and _owner is not None:
            for node in ast.walk(statement):
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                    escaped = _qualified(node, bindings)
                    if escaped:
                        self.evidence.escaped_callback_objects.add(escaped)
        registered = self._flask_callback(statement, bindings, definition)
        if definition is not None:
            executes = registered is True or (
                registered is None and id(definition) in self.executed_definitions
            )
            if executes:
                self.suite(
                    statement.body,
                    _function_bindings(statement, bindings),
                    owner=definition.name,
                )
        bindings[statement.name] = definition.name if definition else None

    def _scan_class(self, statement, bindings, owner):
        definition = self.evidence.at(statement, "class")
        if definition is not None and owner is None:
            members, model_bindings = self._class_members(statement, bindings)
            bases = []
            for base in statement.bases:
                qualified = _qualified(base, bindings)
                if (
                    isinstance(base, ast.Name)
                    and base.id == "object"
                    and base.id not in bindings
                ):
                    qualified = "builtins.object"
                bases.append(qualified)
            self.evidence.classes[definition.name] = (
                definition,
                tuple(bases),
                members,
                model_bindings,
            )
            self._register_admin(statement, bindings, definition.name)
        bindings[statement.name] = definition.name if definition else None

    def _class_members(self, statement, bindings):
        members = {}
        class_bindings = bindings.copy()
        model_bindings = bindings.copy()
        for member in statement.body:
            if isinstance(member, ast.AnnAssign) and member.value is None:
                continue
            if isinstance(member, ast.FunctionDef) and len(member.decorator_list) == 1:
                decorator = member.decorator_list[0]
                if (
                    isinstance(decorator, ast.Call)
                    and _qualified(decorator.func, class_bindings)
                    == "rest_framework.decorators.action"
                ):
                    self.evidence.drf_actions[member] = decorator
            if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)) and all(
                _protocol_method_decorator(decorator, class_bindings)
                for decorator in member.decorator_list
            ):
                self.evidence.protocol_methods.add(member)
            names = _bound_names(member)
            if "model" in names:
                model_bindings = class_bindings.copy()
            if isinstance(member, (ast.Import, ast.ImportFrom)):
                self._imports(member, class_bindings)
            else:
                value = _qualified(_assigned(member)[1], class_bindings)
                class_bindings.update(dict.fromkeys(names, value))
            members.update(dict.fromkeys(names, member))
        return members, model_bindings

    def _register_admin(self, statement, bindings, name):
        if "django" in self.index.shadowed:
            return
        for decorator in statement.decorator_list:
            function = decorator.func if isinstance(decorator, ast.Call) else decorator
            if _qualified(function, bindings) == "django.contrib.admin.register":
                self.evidence.admins.add(name)

    def _scan_assignment(self, statement, bindings, owner):
        self._class_member_overrides(statement, bindings)
        targets, value = _assigned(statement)
        if value is None:
            self._invalidate(statement, bindings, owner)
            return
        if owner is None:
            self._collect_module_function_calls(value, bindings)
        routes = owner is None and any(
            isinstance(target, ast.Name) and target.id == "urlpatterns"
            for target in targets
        )
        self._calls(value, bindings, routes=routes)
        if isinstance(
            value, (ast.Lambda, ast.Dict, ast.List, ast.Tuple, ast.Set)
        ) or any(not isinstance(target, ast.Name) for target in targets):
            self._record_blueprint_uses(value, bindings)
        if self.callback_bindings and isinstance(
            value, (ast.Lambda, ast.Dict, ast.List, ast.Tuple, ast.Set)
        ):
            for node in ast.walk(value):
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                    escaped = _qualified(node, bindings)
                    if escaped:
                        self.evidence.escaped_callback_objects.add(escaped)
        if self.callback_bindings and any(
            not isinstance(target, ast.Name) for target in targets
        ):
            escaped = _qualified(value, bindings)
            if escaped:
                self.evidence.escaped_callback_objects.add(escaped)
        assignment = _Assignment(
            value,
            _qualified(value, bindings),
            _qualified(value.func, bindings) if isinstance(value, ast.Call) else None,
            owner,
        )
        for target in targets:
            if isinstance(target, ast.Name):
                self._bind_name(target.id, bindings, assignment)
            elif _is_settings_key(target, bindings):
                self.settings_module = _literal(value)

    def _bind_name(self, name, bindings, assignment):
        qualified = assignment.qualified
        constructor = _FLASK_PROVIDERS.get(
            assignment.constructor, assignment.constructor
        )
        if (
            constructor in _FLASK_CALLBACKS
            and constructor.split(".", 1)[0] not in self.index.shadowed
        ):
            if constructor == "flask.Flask":
                self.evidence.flask_app_seen = True
            owner = assignment.owner or self.evidence.module
            if constructor == "flask.Blueprint":
                symbol = f"{owner}:{assignment.value.lineno}:{assignment.value.col_offset}"
            else:
                symbol = f"{owner}.{name}"
            qualified = "@" + constructor + ":" + symbol
            if self.callback_bindings:
                self.evidence.callback_objects.add(qualified)
        bindings[name] = qualified
        if assignment.owner is None:
            self.evidence.values[name] = assignment.value
            self.evidence.value_contexts[name] = (
                bindings.copy(),
                self.path_values.copy(),
            )
            self.path_values[name] = _path_expression(
                assignment.value,
                bindings,
                self.evidence.path,
                self.path_values,
            )
        self._mark_application(name, assignment)

    def _mark_application(self, name, assignment):
        if assignment.owner is not None or "django" in self.index.shadowed:
            return
        if (
            self.evidence.path.name not in {"wsgi.py", "asgi.py"}
            or name != "application"
        ):
            return
        if assignment.constructor in _DJANGO_APPLICATIONS:
            definition = self.evidence.definition(
                self.evidence.module + ".application",
                kind="variable",
            )
            if definition is not None:
                self.evidence.targets.append((definition, "django_web_application"))

    def _scan_expression(self, statement, bindings, owner):
        self._class_member_overrides(statement, bindings)
        if owner is None:
            self._collect_module_function_calls(statement.value, bindings)
        self._calls(statement.value, bindings)

    def _scan_for(self, statement, bindings, owner):
        """``for name in (a, b):`` runs its body once per item, as written out.

        If the body can break, continue, return or raise, an item only
        possibly reaches it. Any other loop is invalidated as before.
        """
        loop = _literal_loop(statement)
        if loop is None:
            self._invalidate(statement, bindings, owner)
            return
        name, items, exits = loop
        self._class_member_overrides(statement.iter, bindings)
        if owner is None:
            self._collect_module_function_calls(statement.iter, bindings)
        self._calls(statement.iter, bindings)
        values = [_qualified(item, bindings) for item in items]
        if exits:
            for value in values:
                local = {**bindings, name: value}
                for child in statement.body:
                    self._record_blueprint_uses(child, local)
            self._invalidate(statement, bindings, owner)
            return
        for value in values:
            bindings[name] = value
            self.suite(statement.body, bindings, owner=owner)
        for child in statement.orelse:
            self._invalidate(child, bindings, owner)

    def _collect_module_function_calls(self, expression, bindings):
        for call in _eager_nodes(expression):
            if not isinstance(call, ast.Call):
                continue
            definition = self.evidence.definition(
                _qualified(call.func, bindings), kind="function"
            )
            if (
                definition is not None
                and isinstance(getattr(definition, "node", None), ast.FunctionDef)
                and not any(
                    isinstance(node, (ast.Yield, ast.YieldFrom))
                    for statement in definition.node.body
                    for node in _eager_nodes(statement)
                )
                and self.index._resolve_path(Path(definition.filename))
                == self.evidence.path
            ):
                self.module_function_calls[definition.node.lineno].append(
                    (call.lineno, call.col_offset)
                )

    def _flask_callback(self, node, bindings, definition):
        if definition is None or "flask" in self.index.shadowed:
            return None
        attached = False
        pending_attachment = False
        for decorator in node.decorator_list:
            function = decorator.func if isinstance(decorator, ast.Call) else decorator
            if (
                isinstance(function, ast.Attribute)
                and function.attr in _FLASK_CALLBACKS["flask.Blueprint"]
                and (receiver := _qualified(function.value, bindings))
            ):
                self.evidence.blueprint_decorators.append((definition, receiver))
            qualified = _qualified(function, bindings)
            registered = _flask_decorator(qualified)
            deferred = registered is not None and (
                registered[0].startswith("flask_login.")
                or getattr(function, "attr", None) == "shell_context_processor"
            )
            if registered is None or deferred:
                if qualified and isinstance(function, ast.Attribute):
                    if function.attr in _FLASK_CALLBACK_METHODS:
                        self.evidence.imported_callbacks.append(
                            (definition, qualified.rpartition(".")[0], function.attr)
                        )
                elif isinstance(function, ast.Attribute) and isinstance(
                    function.value, ast.Name
                ):
                    if function.attr in _FLASK_CALLBACK_METHODS:
                        self.evidence.imported_callbacks.append(
                            (
                                definition,
                                self.evidence.module + "." + function.value.id,
                                function.attr,
                            )
                        )
                if deferred:
                    pending_attachment = True
                continue
            source, symbol = registered
            if source == "flask.Blueprint":
                self.evidence.blueprint_callbacks.append(
                    (
                        definition,
                        symbol,
                        qualified.rpartition(".")[2],
                    )
                )
                # Its body cannot prove that its own Blueprint is installed.
                pending_attachment = True
                continue
            self._flask_signature(definition, qualified)
            self.evidence.targets.append((definition, "flask_web_callback"))
            attached = True
        if attached:
            return True
        if pending_attachment:
            return False
        return None

    def _flask_signature(self, definition, registration):
        method = (registration or "").rpartition(".")[2]
        self.evidence.targets.extend(
            _flask_signature_targets(self.index, definition, method)
        )

    def _flask_registration_call(self, call, bindings):
        """``app.teardown_appcontext(close_db)`` in a module importing Flask.

        Flask's extension pattern registers callbacks on an ``app`` parameter
        (``def init_app(app)``), so the receiver cannot be proven a Flask
        object; the module importing Flask and Flask's method name are the
        evidence.
        """
        if "flask" in self.index.shadowed or not self._module_imports_flask():
            return
        if not isinstance(call.func, ast.Attribute):
            return
        method = call.func.attr
        position = _FLASK_REGISTRATION_CALLS.get(method)
        if position is None or len(call.args) <= position:
            return
        argument = call.args[position]
        if not isinstance(argument, ast.Name):
            return
        target = bindings.get(argument.id)
        if not target:
            return
        definition = self.evidence.definition(target, kind="function")
        if definition is None:
            return
        self.evidence.targets.append((definition, "flask_web_callback"))
        self._flask_signature(definition, method)

    def _module_imports_flask(self):
        flask_paths = getattr(self.index, "_flask_importing_paths", None)
        if flask_paths is None:
            flask_paths = frozenset(
                path
                for path, name in self.index.imports
                if name.split(".", 1)[0] == "flask"
            )
            self.index._flask_importing_paths = flask_paths
        return self.evidence.path in flask_paths

    def _calls(self, expression, bindings, *, routes=False):
        references = {}

        def callback_values(node):
            if node in references:
                return references[node]
            values = set()
            if isinstance(node, ast.Name):
                value = bindings.get(node.id)
                if value:
                    values.add(value)
            else:
                for child in ast.iter_child_nodes(node):
                    values.update(callback_values(child))
            references[node] = values
            return values

        for call in _eager_nodes(expression):
            if not isinstance(call, ast.Call):
                continue
            # An object handed to another callable can have its registration
            # methods replaced. The new factory/type proof must stay unknown.
            if self.callback_bindings:
                for argument in [*call.args, *(kw.value for kw in call.keywords)]:
                    self.evidence.escaped_callback_objects.update(
                        callback_values(argument)
                    )
            function = _qualified(call.func, bindings)
            self._blueprint_call(call, function, bindings)
            if not function or not function.endswith(".register_blueprint"):
                for argument in (*call.args, *(item.value for item in call.keywords)):
                    self._record_blueprint_uses(argument, bindings)
                    if (
                        self.track_uncertain_blueprints
                        and function
                        and (module := function.rpartition(".")[0])
                        in self.index.module_names
                        and (value := _qualified(argument, bindings))
                    ):
                        self.evidence.possible_flask_setups.add((module, value))
            self._flask_registration_call(call, bindings)
            if function == "os.environ.setdefault" and len(call.args) >= 2:
                if _literal(call.args[0]) == "DJANGO_SETTINGS_MODULE":
                    self.settings_module = _literal(call.args[1])
            if "django" not in self.index.shadowed:
                self._django_call(call, function, bindings, routes)

    def _blueprint_call(self, call, function, bindings):
        if not function or not function.endswith(".register_blueprint"):
            return
        receiver = function.rpartition(".")[0]
        if function in self.evidence.class_member_overrides:
            for value in (*call.args, *(item.value for item in call.keywords)):
                self._record_blueprint_uses(value, bindings)
            return
        argument = (
            call.args[0]
            if call.args
            else next(
                (item.value for item in call.keywords if item.arg == "blueprint"), None
            )
        )
        blueprint = _qualified(argument, bindings)
        if blueprint:
            self.evidence.blueprint_registrations.add((receiver, blueprint))
        elif argument is not None:
            self._record_blueprint_uses(argument, bindings)

    def _django_call(self, call, function, bindings, routes):
        if function in _DJANGO_LAUNCHERS and isinstance(self.settings_module, str):
            self.evidence.settings.add(self.settings_module)
        if routes and function in {"django.urls.path", "django.urls.re_path"}:
            self._route_call(call, bindings)
        elif routes and function == "django.urls.include" and call.args:
            module = _literal(call.args[0])
            if isinstance(module, str):
                self.evidence.includes.add(module)
        elif function == "django.contrib.admin.site.register" and len(call.args) > 1:
            target = _qualified(call.args[1], bindings)
            if target:
                self.evidence.admins.add(target)

    def _route_call(self, call, bindings):
        view = (
            call.args[1]
            if len(call.args) > 1
            else next(
                (kw.value for kw in call.keywords if kw.arg == "view"),
                None,
            )
        )
        if not isinstance(view, ast.Call) or not isinstance(view.func, ast.Attribute):
            return
        if view.func.attr != "as_view":
            return
        target = _qualified(view.func.value, bindings)
        if target:
            self.evidence.routes.append(target)
            if view.args or view.keywords:
                self.evidence.view_overrides.add(target)


_SETTING_MUTATORS = {"append", "extend", "insert", "add", "update", "setdefault"}
_SCOPES_FOR_SETTINGS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


def _protocol_method_decorator(decorator, bindings):
    if (
        isinstance(decorator, ast.Name)
        and decorator.id in {"classmethod", "staticmethod"}
        and decorator.id not in bindings
    ):
        return True
    return _qualified(decorator, bindings) in {
        "builtins.classmethod",
        "builtins.staticmethod",
    }


def _authentication_backend_invalidates(statement):
    """Destructive or escaped list state needs a later full assignment."""
    if isinstance(statement, ast.Delete):
        return any(
            _setting_root(target) == "AUTHENTICATION_BACKENDS"
            for target in statement.targets
        )
    if isinstance(statement, (ast.Assign, ast.AnnAssign)):
        targets, expression = _assigned(statement)
        if any(
            isinstance(target, ast.Subscript)
            and _setting_root(target) == "AUTHENTICATION_BACKENDS"
            for target in targets
        ):
            return True
    elif isinstance(statement, ast.AugAssign):
        if _setting_root(
            statement.target
        ) == "AUTHENTICATION_BACKENDS" and not isinstance(statement.op, ast.Add):
            return True
        expression = statement.value
    elif isinstance(statement, ast.Expr):
        expression = statement.value
    elif isinstance(statement, (ast.If, ast.While)):
        expression = statement.test
    else:
        return False
    if expression is None:
        return False
    for node in _eager_nodes(expression):
        if not isinstance(node, ast.Call):
            continue
        if (
            isinstance(node.func, ast.Attribute)
            and _setting_root(node.func.value) == "AUTHENTICATION_BACKENDS"
            and node.func.attr not in {"append", "extend", "insert"}
        ):
            return True
        if any(
            isinstance(argument, ast.Name) and argument.id == "AUTHENTICATION_BACKENDS"
            for argument in (*node.args, *(keyword.value for keyword in node.keywords))
        ):
            return True
    return False


def _authentication_backend_mutations(statement):
    """Only direct list operations can register an authentication backend."""
    if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
        call = statement.value
        if not isinstance(call.func, ast.Attribute) or call.keywords:
            return
        receiver = call.func.value
        if (
            not isinstance(receiver, ast.Name)
            or receiver.id != "AUTHENTICATION_BACKENDS"
        ):
            return
        if call.func.attr == "append" and len(call.args) == 1:
            if isinstance(call.args[0], ast.Constant):
                yield call.args[0]
        elif call.func.attr == "extend" and len(call.args) == 1:
            if isinstance(call.args[0], (ast.List, ast.Tuple)):
                yield call.args[0]
        elif call.func.attr == "insert" and len(call.args) == 2:
            if isinstance(call.args[1], ast.Constant):
                yield call.args[1]
    elif (
        isinstance(statement, ast.AugAssign)
        and isinstance(statement.op, ast.Add)
        and isinstance(statement.target, ast.Name)
        and statement.target.id == "AUTHENTICATION_BACKENDS"
    ):
        if isinstance(statement.value, (ast.List, ast.Tuple)):
            yield statement.value
    elif isinstance(statement, (ast.Assign, ast.AnnAssign)):
        targets, value = _assigned(statement)
        for target in targets:
            if (
                isinstance(target, ast.Subscript)
                and isinstance(target.value, ast.Name)
                and target.value.id == "AUTHENTICATION_BACKENDS"
            ):
                if isinstance(target.slice, ast.Constant) and isinstance(
                    target.slice.value, int
                ):
                    if isinstance(value, ast.Constant):
                        yield value
                elif isinstance(target.slice, ast.Slice) and isinstance(
                    value, (ast.List, ast.Tuple)
                ):
                    yield value


def _uses_global_setting(function, name):
    statements = list(_module_level_statements(function.body))
    globals_ = {
        item
        for statement in statements
        if isinstance(statement, ast.Global)
        for item in statement.names
    }
    if name in globals_:
        return True
    arguments = [
        *function.args.posonlyargs,
        *function.args.args,
        *function.args.kwonlyargs,
        function.args.vararg,
        function.args.kwarg,
    ]
    if any(argument is not None and argument.arg == name for argument in arguments):
        return False
    return not any(name in _bound_names(statement) for statement in function.body)


def _possible_module_statements(statements):
    """Import-time statements on possible paths, excluding literal dead arms."""
    for statement in statements:
        if isinstance(statement, _SCOPES_FOR_SETTINGS):
            continue
        yield statement
        if isinstance(statement, (ast.Return, ast.Raise)):
            return True
        if isinstance(statement, ast.If):
            if isinstance(statement.test, ast.Constant):
                if statement.test.value:
                    terminated = yield from _possible_module_statements(statement.body)
                else:
                    terminated = yield from _possible_module_statements(
                        statement.orelse
                    )
                if terminated:
                    return True
            else:
                body_terminated = yield from _possible_module_statements(statement.body)
                else_terminated = yield from _possible_module_statements(
                    statement.orelse
                )
                if body_terminated and else_terminated:
                    return True
            continue
        for name in ("body", "orelse", "finalbody"):
            children = getattr(statement, name, None)
            if isinstance(children, list):
                yield from _possible_module_statements(children)
        for handler in getattr(statement, "handlers", None) or ():
            yield from _possible_module_statements(handler.body)
        for case in getattr(statement, "cases", None) or ():
            yield from _possible_module_statements(case.body)
    return False


def _setting_root(node):
    while isinstance(node, ast.Subscript):
        node = node.value
    if isinstance(node, ast.Name) and node.id.isupper():
        return node.id
    return None


def _setting_mutations(statement):
    """(UPPER_CASE name, added value) pairs for an in-place update."""
    if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
        call = statement.value
        if isinstance(call.func, ast.Attribute) and call.func.attr in _SETTING_MUTATORS:
            name = _setting_root(call.func.value)
            if name:
                for value in (*call.args, *(kw.value for kw in call.keywords)):
                    yield name, value
    elif isinstance(statement, ast.AugAssign):
        name = _setting_root(statement.target)
        if name:
            yield name, statement.value
    elif isinstance(statement, (ast.Assign, ast.AnnAssign)):
        targets, value = _assigned(statement)
        if value is None:
            return
        for target in targets:
            if isinstance(target, ast.Subscript):
                name = _setting_root(target)
                if name:
                    yield name, value


def _resolve_from_module(statement, package):
    if not statement.level:
        return statement.module
    parts = package.split(".") if package else []
    if statement.level - 1 > len(parts):
        return None
    base = parts[: len(parts) - (statement.level - 1)]
    if statement.module:
        base.append(statement.module)
    return ".".join(base) or None


def _function_bindings(statement, bindings):
    local = bindings.copy()
    arguments = [
        *statement.args.posonlyargs,
        *statement.args.args,
        *statement.args.kwonlyargs,
    ]
    arguments.extend(
        arg for arg in (statement.args.vararg, statement.args.kwarg) if arg is not None
    )
    for argument in arguments:
        local[argument.arg] = None
    return local


def _is_settings_key(target, bindings):
    return (
        isinstance(target, ast.Subscript)
        and _qualified(target.value, bindings) == "os.environ"
        and _literal(target.slice) == "DJANGO_SETTINGS_MODULE"
    )


def _flask_decorator(qualified):
    if not qualified:
        return None
    factory, _, method = qualified.rpartition(".")
    source, _, symbol = factory.lstrip("@").partition(":")
    if factory.startswith("@") and method in _FLASK_CALLBACKS.get(source, ()):
        return source, symbol
    return None


def _flask_signature_targets(index, definition, method):
    """Keep arguments supplied under Flask's callback contract."""
    node = getattr(definition, "node", None)
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return
    positional = [*node.args.posonlyargs, *node.args.args]
    if method in _FLASK_BLUEPRINT_ROUTES:
        supplied = [*positional, *node.args.kwonlyargs]
    elif method in _FLASK_CALLBACK_ARITY:
        supplied = positional[: _FLASK_CALLBACK_ARITY[method]]
    else:
        return
    parameters = index.parameters.get(definition.name, {})
    for argument in supplied:
        if (parameter := parameters.get(argument.arg)) is not None:
            yield parameter, "flask_callback_signature"


def _execution_graph(index, definitions):
    children = defaultdict(set)
    for definition in definitions:
        for name in definition.called_by:
            callers = (
                item
                for item in index.all_by_name.get(name, ())
                if item.type in {"function", "method"}
            )
            for caller in callers:
                children[id(caller)].add(id(definition))
    return children


def _flask_app_factories(index):
    """Module-level ``create_app``/``make_app`` in modules that import Flask."""
    if "flask" in index.shadowed:
        return []
    flask_modules = {
        path for path, name in index.imports if name.split(".", 1)[0] == "flask"
    }
    factories = []
    for name, group in index.by_name.items():
        if name.rpartition(".")[2] not in _FLASK_APP_FACTORY_NAMES:
            continue
        for definition in group:
            if definition.type != "function":
                continue
            path = index._resolve_path(Path(definition.filename))
            if path in flask_modules:
                factories.append(definition)
    return factories


def _executed_definitions(index):
    """Follow existing execution evidence once, rather than per function."""
    definitions = [
        item
        for group in index.all_by_name.values()
        for item in group
        if item.type in {"function", "method"}
    ]
    roots = {
        id(item)
        for item in definitions
        if _EXECUTION_MARKERS.intersection(item.heuristic_refs)
    }
    roots.update(id(item) for item in _flask_app_factories(index))
    children = _execution_graph(index, definitions)
    pending = list(roots)
    while pending:
        for child in children.get(pending.pop(), ()):
            if child not in roots:
                roots.add(child)
                pending.append(child)
    return roots


def _flask_exports(modules, index):
    scanners = {module.module: module for module in modules}
    escaped = {value for module in modules for value in module.escaped_callback_objects}
    objects = {value for module in modules for value in module.callback_objects}

    def exported_object(qualified, seen=frozenset(), method=None):
        if qualified in seen or len(seen) >= 24:
            return None
        if qualified.startswith("@"):
            source, _, symbol = qualified[1:].partition(":")
            if (
                source in _FLASK_CALLBACKS
                and source.split(".", 1)[0] not in index.shadowed
            ):
                if (
                    source.startswith("flask_login.")
                    or method == "shell_context_processor"
                ) and qualified not in objects:
                    return None
                if (
                    source.startswith("flask_login.")
                    or method == "shell_context_processor"
                ) and (qualified in escaped or symbol in escaped or source in escaped):
                    return None
                return source, symbol, qualified
            return None
        name, _, member = qualified.rpartition(".")
        module = scanners.get(name)
        if module is None:
            return None
        value = module.bindings.get(member)
        if isinstance(value, str):
            return exported_object(value, seen | {qualified}, method)
        return None

    return exported_object


def reconcile_flask_blueprint_decorators(definitions, file_contexts, refs, files, root):
    """Remove decorator-only roots when a scanned Flask app owns attachment."""
    if not any(
        "flask" in getattr(flags, "detected_frameworks", ())
        for _defs, _tests, flags, _file, _module, _config in file_contexts
    ):
        return
    root = root.resolve()
    paths = (
        path
        for file in files
        if (path := Path(file).resolve()).suffix in {".py", ".pyi"}
        and path.is_relative_to(root)
    )
    parsed = parse_python_files(paths)
    index = _DefinitionIndex(definitions, parsed, root)
    if "flask" in index.shadowed:
        return
    modules = []
    factories = {id(definition) for definition in _flask_app_factories(index)}
    for module in parsed:
        scanner = _WebScanner(index, module, factories, track_uncertain_blueprints=True)
        scanner.suite(module.tree.body, scanner.evidence.bindings)
        if scanner.module_function_calls:
            called = {
                id(definition)
                for line in scanner.module_function_calls
                if (definition := index.by_location.get((scanner.evidence.path, line)))
                is not None
            }
            if called - factories:
                scanner = _WebScanner(
                    index, module, factories | called, track_uncertain_blueprints=True
                )
                scanner.suite(module.tree.body, scanner.evidence.bindings)
        modules.append(scanner.evidence)
    if not any(module.flask_app_seen for module in modules):
        return
    resolve = _flask_exports(modules, index)
    _, uncertain = _flask_blueprint_attachments(modules, resolve)
    app_modules = _flask_application_sources(modules, resolve)
    # A project setup helper can register blueprints through its app parameter.
    # Retain declaration hints in code reachable from these unmodeled calls.
    setup_modules = {
        module_name
        for module in modules
        for module_name, argument in module.possible_flask_setups
        if (target := resolve(argument)) is not None and target[0] == "flask.Flask"
    }
    app_modules.difference_update(_flask_import_closure(modules, setup_modules))
    managed = Counter()
    for module in modules:
        if module.module not in app_modules:
            continue
        for definition, receiver in module.blueprint_decorators:
            target = resolve(receiver)
            if (
                target is not None
                and target[0] == "flask.Blueprint"
                and target[1] not in uncertain
            ):
                managed[definition] += 1

    discarded_refs = Counter()
    lines = defaultdict(set)
    for definition, decorator_count in managed.items():
        if decorator_count != len(definition.node.decorator_list):
            continue
        definition._registration_decorator_inactive = True
        lines[Path(definition.filename).resolve()].add(definition.line)
        discarded_refs[definition.name, str(definition.filename)] += (
            definition._framework_decorator_ref_count
        )
    for _defs, _tests, flags, file, _module, _config in file_contexts:
        if lines and (managed_lines := lines.get(Path(file).resolve())):
            flags.framework_decorated_lines.difference_update(managed_lines)
    if discarded_refs:
        retained = []
        for reference in refs:
            key = reference[0], str(reference[1])
            if discarded_refs[key]:
                discarded_refs[key] -= 1
            else:
                retained.append(reference)
        refs[:] = retained


def _flask_application_sources(modules, resolve):
    apps = {
        module.module
        for module in modules
        if module.flask_app_seen
        or any(
            value
            and (target := resolve(value)) is not None
            and target[0] == "flask.Flask"
            for value in module.bindings.values()
        )
    }
    return _flask_import_closure(modules, apps)


def _flask_import_closure(modules, reached):
    by_name = {module.module: module for module in modules}
    pending = list(reached)
    while pending:
        for name in by_name[pending.pop()].imported_modules.intersection(by_name):
            if name not in reached:
                reached.add(name)
                pending.append(name)
    return reached


def _flask_blueprint_attachments(modules, resolve):
    registered = set()
    uncertain = set()
    children = defaultdict(set)
    for module in modules:
        uncertain.update(
            target[1]
            for name in module.uncertain_blueprints
            if (target := resolve(name)) is not None and target[0] == "flask.Blueprint"
        )
        for source, destination in module.blueprint_registrations:
            parent = resolve(source)
            child = resolve(destination)
            if child is None or child[0] != "flask.Blueprint":
                continue
            if parent is None:
                uncertain.add(child[1])
            elif parent[0] == "flask.Flask":
                registered.add(child[1])
            elif parent[0] == "flask.Blueprint":
                children[parent[1]].add(child[1])
    for addresses in (registered, uncertain):
        pending = list(addresses)
        while pending:
            for child in children.get(pending.pop(), ()):
                if child not in addresses:
                    addresses.add(child)
                    pending.append(child)
    return registered, uncertain


def _blueprint_targets(modules, index):
    exported_object = _flask_exports(modules, index)
    mutations = {
        name
        for module in modules
        for name in (*module.class_member_overrides, *module.callback_mutations)
    }

    def intact(*names):
        return not any(
            name == changed or name.startswith(changed + ".")
            for name in names
            for changed in mutations
        )

    registered, _ = _flask_blueprint_attachments(modules, exported_object)
    found = []
    for module in modules:
        for definition, symbol, method in module.blueprint_callbacks:
            if symbol in registered:
                found.append((definition, "flask_web_callback"))
                found.extend(_flask_signature_targets(index, definition, method))
    for module in modules:
        for definition, qualified, method in module.imported_callbacks:
            target = exported_object(qualified, method=method)
            if target is None:
                continue
            source, symbol, bound = target
            if method not in _FLASK_CALLBACKS[source]:
                continue
            strict = (
                source.startswith("flask_login.") or method == "shell_context_processor"
            )
            if strict and not intact(
                module.module,
                source + "." + method,
                symbol + "." + method,
                bound + "." + method,
            ):
                continue
            if source == "flask.Blueprint" and symbol not in registered:
                continue
            found.append((definition, "flask_web_callback"))
            found.extend(_flask_signature_targets(index, definition, method))
    return found


def find_web_framework_targets(
    index: Any,
    parsed: Iterable[ParsedPythonFile],
    root: Path,
    *,
    exclude_folders: Iterable[str] | None = None,
    progress_callback=None,
) -> list[tuple[Any, str]]:
    from skylos.deadcode.django_framework_liveness import _looks_like_settings
    from skylos.deadcode.python_ast import parsed_source

    parsed_list = list(parsed)
    callback_bindings = any(
        name.split(".", 1)[0]
        in {"django", "flask", "flask_login", "rest_framework"} - index.shadowed
        for _, name in index.imports
    )
    if not callback_bindings:
        # Settings modules without a django/flask import must define
        # ``INSTALLED_APPS`` (see ``_looks_like_settings``).
        settings_candidates = [
            module
            for module in parsed_list
            if (source := parsed_source(module)) is None or "INSTALLED_APPS" in source
        ]
        if not settings_candidates:
            return []
        executed = _executed_definitions(index)
        candidate_evidence = {
            id(module): _WebScanner(index, module, executed, False).collect()
            for module in settings_candidates
        }
        if not any(_looks_like_settings(ev) for ev in candidate_evidence.values()):
            return []
        modules = [
            candidate_evidence[id(module)]
            if id(module) in candidate_evidence
            else _WebScanner(index, module, executed, False).collect()
            for module in parsed_list
        ]
    else:
        executed = _executed_definitions(index)
        modules = [
            _WebScanner(index, module, executed, callback_bindings).collect()
            for module in parsed_list
        ]
    start_phase(progress_callback, "linking web framework registrations")
    scanners = {module.module: module for module in modules}
    has_framework_import = callback_bindings
    has_settings = any(_looks_like_settings(scanner) for scanner in scanners.values())
    # Settings modules often configure Django without importing it
    # (``INSTALLED_APPS`` + ``SECRET_KEY`` / ``ROOT_URLCONF``).
    if not has_framework_import and not has_settings:
        return []
    classes = {
        name: info for module in modules for name, info in module.classes.items()
    }
    targets = [target for module in modules for target in module.targets]
    targets.extend(
        (definition, "flask_app_factory") for definition in _flask_app_factories(index)
    )
    targets.extend(_blueprint_targets(modules, index))
    if "django" not in index.shadowed:
        targets.extend(
            find_django_targets(
                index, scanners, classes, root, exclude_folders=exclude_folders
            )
        )
    return targets
