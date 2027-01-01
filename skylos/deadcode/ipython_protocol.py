"""IPython display and completion callbacks on source-resolved objects.

https://ipython.readthedocs.io/en/stable/config/integrating.html
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

from skylos.deadcode._registration_common import _executed_nodes
from skylos.deadcode.external_protocols import (
    _bindings_in,
    _Collector,
    _instance_masks_method,
    find_external_protocol_callbacks,
)
from skylos.deadcode.public_api import _all_info, _is_public_module
from skylos.deadcode.signature_contracts import _mark_contract_parameter

_FORMATS = {
    "_repr_pretty_": "text/plain",
    "_repr_html_": "text/html",
    "_repr_javascript_": "application/javascript",
    "_repr_jpeg_": "image/jpeg",
    "_repr_json_": "application/json",
    "_repr_latex_": "text/latex",
    "_repr_markdown_": "text/markdown",
    "_repr_pdf_": "application/pdf",
    "_repr_png_": "image/png",
    "_repr_svg_": "image/svg+xml",
}
_BEFORE_FILTERS = frozenset({"_ipython_display_", "_repr_mimebundle_"})
_DISPLAY = _BEFORE_FILTERS.union(_FORMATS)
_INTERACTIVE = _DISPLAY | {"_ipython_key_completions_"}
_DISPLAY_CALLS = frozenset(
    {"IPython.display.display", "IPython.core.display_functions.display"}
)


def _mime_filter(node):
    if node is None or (isinstance(node, ast.Constant) and node.value is None):
        return frozenset()
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)) and all(
        isinstance(item, ast.Constant) and isinstance(item.value, str)
        for item in node.elts
    ):
        return frozenset(item.value for item in node.elts)
    return None


def _display_names(options):
    raw = options.get("raw")
    if raw is not None and (not isinstance(raw, ast.Constant) or raw.value):
        return None
    include = _mime_filter(options.get("include"))
    exclude = _mime_filter(options.get("exclude"))
    if include is None or exclude is None:
        return None
    return _BEFORE_FILTERS.union(
        name
        for name, mime in _FORMATS.items()
        if (not include or mime in include) and mime not in exclude
    )


def _receivers(callee, call):
    options = {item.arg: item.value for item in call.keywords}
    if None in options or any(isinstance(arg, ast.Starred) for arg in call.args):
        return
    if callee in _DISPLAY_CALLS:
        names = _display_names(options)
        if names:
            for arg in call.args:
                yield arg, names
    elif callee == "IPython.lib.pretty.pretty" and call.args:
        yield call.args[0], {"_repr_pretty_"}
    elif callee == "IPython.start_ipython":
        namespace = options.get("user_ns")
        if isinstance(namespace, ast.Dict):
            keys = [
                key.value
                for key in namespace.keys
                if isinstance(key, ast.Constant) and isinstance(key.value, str)
            ]
            if len(set(keys)) == len(namespace.keys):
                for value in namespace.values:
                    yield value, _INTERACTIVE


def _bound_parameters(method, name, binding):
    """Bind the protocol's arguments only, leaving arbitrary defaults unused."""
    args = method.args
    positional = [*args.posonlyargs, *args.args]
    # IPython.lib.pretty calls cls._repr_pretty_(obj, printer, cycle).
    if name == "_repr_pretty_":
        count = 4 if binding == "classmethod" else 3
    else:
        count = 0 if binding == "staticmethod" else 1
    keywords = {"include", "exclude"} if name == "_repr_mimebundle_" else set()
    if count > len(positional) and not args.vararg:
        return None
    supplied = {arg.arg for arg in positional[:count]}
    named = {arg.arg for arg in (*args.args, *args.kwonlyargs)}
    if keywords & named & supplied or (keywords - named and not args.kwarg):
        return None
    supplied.update(keywords & named)
    required = positional[: len(positional) - len(args.defaults)]
    required.extend(
        arg
        for arg, default in zip(args.kwonlyargs, args.kw_defaults)
        if default is None
    )
    if any(arg.arg not in supplied for arg in required):
        return None
    if args.vararg and count > len(positional):
        supplied.add(args.vararg.arg)
    if args.kwarg and keywords - named:
        supplied.add(args.kwarg.arg)
    if any(
        isinstance(node, (ast.Yield, ast.YieldFrom))
        for node in _executed_nodes(method.body)
    ):
        return None
    return supplied


def _binding_kind(method, members, context, *, accessor=False):
    if not method.decorator_list:
        return "instance"
    if len(method.decorator_list) == 1:
        decorator = method.decorator_list[0]
        if (
            isinstance(decorator, ast.Name)
            and (
                decorator.id in {"staticmethod", "classmethod"}
                or (accessor and decorator.id == "property")
            )
            and decorator.id not in members
            and decorator.id not in context
        ):
            return decorator.id
    return None


def _members(owner):
    """Track direct method aliases at the point of assignment in the class body."""
    members = {}
    redirected = set()
    for item in owner.body:
        if isinstance(item, (ast.Global, ast.Nonlocal)):
            redirected.update(item.names)
        if isinstance(item, ast.FunctionDef):
            members[item.name] = item
            continue
        if isinstance(item, (ast.Assign, ast.AnnAssign)):
            targets = item.targets if isinstance(item, ast.Assign) else [item.target]
            if len(targets) == 1 and isinstance(targets[0], ast.Name):
                if isinstance(item.value, ast.Name):
                    members[targets[0].id] = members.get(item.value.id)
                    continue
                if isinstance(item.value, ast.Constant):
                    members[targets[0].id] = item.value
                    continue
        for bound in _bindings_in([item]).names:
            members[bound] = None
    return {name: value for name, value in members.items() if name not in redirected}


@dataclass
class _Hook:
    method: object
    name: str
    parameters: set[str]
    display_site: tuple[Path, int, int] | None = None


def _direct_return(method):
    body = method.body
    if not isinstance(body[-1], ast.Return):
        return None
    if len(body) == 1 or (len(body) == 2 and ast.get_docstring(method) is not None):
        return body[-1]
    return None


def _bundle_formats(method):
    """A directly returned bundle takes precedence for its own MIME keys."""
    statement = _direct_return(method)
    if statement is None:
        return None
    result = statement.value
    if isinstance(result, ast.Tuple) and len(result.elts) == 2:
        result = result.elts[0]
    if result is None or (isinstance(result, ast.Constant) and result.value is None):
        return set()
    if isinstance(result, ast.Dict) and all(
        isinstance(key, ast.Constant) and isinstance(key.value, str)
        for key in result.keys
    ):
        return {key.value for key in result.keys}
    return None


def _dispatch(hooks, complete):
    """IPython catches formatter errors. Preserve uncertainty for fallback calls."""
    if "_ipython_display_" in hooks:
        conditional = hooks.keys() & (_DISPLAY - {"_ipython_display_"})
    elif "_repr_mimebundle_" in hooks and hooks.keys() & _FORMATS.keys():
        covered = _bundle_formats(hooks["_repr_mimebundle_"].method.node)
        conditional = {
            name
            for name in hooks.keys() & _FORMATS.keys()
            if covered is None or _FORMATS[name] in covered
        }
    else:
        return list(hooks.values()), complete
    for name in conditional:
        del hooks[name]
    return list(hooks.values()), complete and not conditional


def _formatter_members(owners, names):
    remaining = set(names)
    for owner in owners:
        members = _members(owner)
        for name in sorted(remaining.intersection(members)):
            method = members[name]
            # Pretty printing walks class dictionaries and skips non-callables.
            if name == "_repr_pretty_" and isinstance(method, ast.Constant):
                continue
            remaining.remove(name)
            if not isinstance(method, ast.Constant):
                yield owner, members, name, method
        # Each class's own pretty method wins over its repr, which in turn
        # wins over a pretty method inherited from a later class in the MRO.
        if "_repr_pretty_" in remaining and "__repr__" in members:
            fallback = members["__repr__"]
            if not isinstance(fallback, ast.Constant):
                remaining.remove("_repr_pretty_")
                if fallback is None or fallback.decorator_list:
                    yield owner, members, "_repr_pretty_", None


class _IPython(_Collector):
    library = "IPython"
    optional_imports = True
    external_names = _DISPLAY_CALLS | {
        "IPython.display",
        "IPython.core.display_functions",
        "IPython.lib.pretty",
        "IPython.lib.pretty.pretty",
        "IPython.start_ipython",
    }

    def _callback(self, node, bindings, caller):
        callee = self._value(node.func, bindings)
        if callee not in self.external_names:
            return
        for arg, names in _receivers(callee, node):
            value = self._value(arg, bindings)
            if not isinstance(value, tuple) or value[0] != "instance":
                continue
            cls = value[1]
            hooks, complete = self._hooks(cls, names)
            for hook in hooks:
                # Interactive namespace values can be used for more than display.
                if complete and callee in _DISPLAY_CALLS:
                    hook.display_site = (self.path, arg.lineno, arg.col_offset)
                key = id(hook.method), id(caller), hook.name, hook.display_site
                self.found[key] = hook, caller, cls

    def _hooks(self, cls, names, *, exported=False):
        owners = [c for c in self._mro(cls) or () if isinstance(c, ast.ClassDef)]
        # An unresolved base or metaclass prevents proof of a concrete call.
        # A local declaration can still be part of the exported object's API.
        if exported and not owners and cls not in self.invalid_classes:
            owners = [cls]
        if any("__new__" in _bindings_in(c.body).names for c in owners):
            return [], False
        hooks = {}
        complete = True
        for owner, members, name, method in _formatter_members(owners, names):
            provider = self.imports.owners[owner]
            if method is None or (
                name != "_repr_pretty_"
                and any(_instance_masks_method(c, name) for c in owners)
            ):
                complete = False
                continue
            binding = _binding_kind(method, members, provider.class_contexts[owner])
            if binding is None:
                complete = False
                continue
            params = _bound_parameters(method, name, binding)
            if params is None:
                continue
            definition = provider._definition(method)
            if definition is None:
                complete = False
            else:
                hooks[name] = _Hook(definition, name, params)
        return _dispatch(hooks, complete)


def _accessor_constructor(method, binding):
    """Resolve a direct constructor call only when its name comes from the module."""
    statement = _direct_return(method)
    if statement is None or not isinstance(statement.value, ast.Call):
        return None
    callee = statement.value.func
    if not isinstance(callee, ast.Name) or _bindings_in(method.body).names:
        return None
    args = method.args
    if binding != "staticmethod" and not (args.posonlyargs or args.args or args.vararg):
        return None
    if (
        binding == "property"
        and _bound_parameters(method, method.name, binding) is None
    ):
        return None
    parameters = (
        *args.posonlyargs,
        *args.args,
        *args.kwonlyargs,
        args.vararg,
        args.kwarg,
    )
    if any(arg and arg.arg == callee.id for arg in parameters):
        return None
    return callee.id


def _returned_instances(cls, provider, bindings):
    """A public accessor can expose an object whose class is not exported."""
    members = _members(cls)
    for name, method in members.items():
        if name.startswith("_") or not isinstance(method, ast.FunctionDef):
            continue
        binding = _binding_kind(
            method, members, provider.class_contexts[cls], accessor=True
        )
        if binding is None:
            continue
        target = bindings.get(_accessor_constructor(method, binding))
        if isinstance(target, ast.ClassDef) and not _instance_masks_method(cls, name):
            yield target


def _export_hooks(imports, prepared, public):
    """Exported instances may be formatted in notebooks outside the scan."""
    exposed = {
        cls
        for _, provider in prepared
        for name in public.get(provider.path, ())
        if (cls := imports.exports.get(f"{provider.module_name}.{name}")) is not None
    }
    returned = set()
    for module, provider in prepared:
        owners = [
            node
            for node in module.tree.body
            if node in exposed and node not in imports.invalid_classes
        ]
        if not owners:
            continue
        bindings: dict[str, object] = {}
        provider._suite(module.tree.body, {}, None, bindings, {}, False)
        for cls in owners:
            returned.update(_returned_instances(cls, provider, bindings))
    hooks = {}
    for cls in exposed | returned:
        if cls in imports.invalid_classes:
            continue
        provider = imports.owners[cls]
        candidates, _ = provider._hooks(cls, _INTERACTIVE, exported=True)
        for hook in candidates:
            hooks[id(hook.method), hook.name] = hook
    return sorted(hooks.values(), key=lambda hook: (hook.method.name, hook.name))


def ipython_callbacks(definitions, parsed, root):
    if not any(d.simple_name in _INTERACTIVE for d in definitions.values()):
        return [], []
    public = {}
    for module in parsed:
        _, names = _all_info(module.tree)
        if names and _is_public_module(module.path, root):
            public[module.path.resolve()] = names
    exports: list[_Hook] = []

    def inspect_exports(imports, prepared):
        exports.extend(_export_hooks(imports, prepared, public))

    callbacks = find_external_protocol_callbacks(
        definitions,
        parsed,
        root,
        collector_type=_IPython,
        inspect_exports=inspect_exports if public else None,
    )
    return callbacks, exports


def mark_hook_bindings(definitions, hooks, reached, survivors):
    """An unused caller cannot establish a signature or an alias contract."""
    if not hooks:
        return
    live = survivors | reached
    mark_protocol_parameters(
        definitions,
        [
            hook
            for hook, caller in hooks
            if id(hook.method) in reached and (caller is None or id(caller) in live)
        ],
    )


def mark_protocol_parameters(definitions, hooks, *, reason="external_protocol"):
    if not hooks:
        return
    bindings = {
        (d.filename, d.name): d
        for d in definitions.values()
        if d.type in {"parameter", "variable"}
    }
    for hook in hooks:
        method = hook.method
        for name in hook.parameters:
            param = bindings.get((method.filename, f"{method.name}.{name}"))
            if param is not None:
                _mark_contract_parameter(param)
        if hook.name != method.simple_name:
            owner = method.name.rpartition(".")[0]
            alias = bindings.get((method.filename, f"{owner}.{hook.name}"))
            if alias is not None:
                alias.references = max(1, alias.references)
                alias.heuristic_refs[f"dead_code_liveness:{reason}"] = 1.0
