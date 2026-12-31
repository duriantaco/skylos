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
from skylos.deadcode.signature_contracts import _mark_contract_parameter

_DISPLAY = frozenset(
    {
        "_ipython_display_",
        "_repr_mimebundle_",
        "_repr_pretty_",
        "_repr_html_",
        "_repr_javascript_",
        "_repr_jpeg_",
        "_repr_json_",
        "_repr_latex_",
        "_repr_markdown_",
        "_repr_pdf_",
        "_repr_png_",
        "_repr_svg_",
    }
)
_INTERACTIVE = _DISPLAY | {"_ipython_key_completions_"}
_DISPLAY_CALLS = {"IPython.display.display", "IPython.core.display_functions.display"}


def _receivers(callee, call):
    options = {item.arg: item.value for item in call.keywords}
    if None in options or any(isinstance(arg, ast.Starred) for arg in call.args):
        return
    if callee in _DISPLAY_CALLS:
        # Raw data bypasses formatters. A selection can exclude individual hooks.
        if options.keys() & {"raw", "include", "exclude"}:
            return
        for arg in call.args:
            yield arg, _DISPLAY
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


def _bound_parameters(method, name, *, static):
    """Bind the protocol's arguments only, leaving arbitrary defaults unused."""
    args = method.args
    positional = [*args.posonlyargs, *args.args]
    count = (0 if static else 1) + (2 if name == "_repr_pretty_" else 0)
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


def _static_binding(method, members, context):
    if not method.decorator_list:
        return False
    if len(method.decorator_list) == 1:
        decorator = method.decorator_list[0]
        if (
            isinstance(decorator, ast.Name)
            and decorator.id in {"staticmethod", "classmethod"}
            and decorator.id not in members
            and decorator.id not in context
        ):
            return decorator.id == "staticmethod"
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

    def _hooks(self, cls, names):
        owners = [c for c in self._mro(cls) or () if isinstance(c, ast.ClassDef)]
        if any("__new__" in _bindings_in(c.body).names for c in owners):
            return [], False
        unresolved = set(names)
        hooks = []
        complete = True
        for owner in owners:
            provider = self.imports.owners[owner]
            members = _members(owner)
            for name in sorted(unresolved.intersection(members)):
                unresolved.remove(name)
                method = members[name]
                if isinstance(method, ast.Constant):
                    continue
                # An opaque descriptor or write can supply another valid
                # formatter. Keep the ordinary external receiver uncertainty.
                if method is None or any(
                    _instance_masks_method(c, name) for c in owners
                ):
                    complete = False
                    continue
                static = _static_binding(
                    method, members, provider.class_contexts[owner]
                )
                if static is None:
                    complete = False
                    continue
                params = _bound_parameters(method, name, static=static)
                if params is None:
                    continue
                definition = provider._definition(method)
                if definition is None:
                    complete = False
                else:
                    hooks.append(_Hook(definition, name, params))
        return hooks, complete


def ipython_callbacks(definitions, parsed, root):
    if not any(d.simple_name in _INTERACTIVE for d in definitions.values()):
        return []
    return find_external_protocol_callbacks(
        definitions, parsed, root, collector_type=_IPython
    )


def mark_hook_bindings(definitions, hooks, reached, survivors):
    """An unused caller cannot establish a signature or an alias contract."""
    if not hooks:
        return
    bindings = {
        (d.filename, d.name): d
        for d in definitions.values()
        if d.type in {"parameter", "variable"}
    }
    live = survivors | reached
    for hook, caller in hooks:
        method = hook.method
        if id(method) not in reached or (caller is not None and id(caller) not in live):
            continue
        for name in hook.parameters:
            param = bindings.get((method.filename, f"{method.name}.{name}"))
            if param is not None:
                _mark_contract_parameter(param)
        if hook.name != method.simple_name:
            owner = method.name.rpartition(".")[0]
            alias = bindings.get((method.filename, f"{owner}.{hook.name}"))
            if alias is not None:
                alias.references = max(1, alias.references)
                alias.heuristic_refs["dead_code_liveness:external_protocol"] = 1.0
