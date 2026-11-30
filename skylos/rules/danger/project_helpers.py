"""Project-wide provider checks for static CFG summaries."""

import ast

from .danger_fs.prefix_separator import scope_bindings
from .import_proof import _effects, _provider_effects, provider_is_unshadowed
from .module_namespace import _dotted, attribute_write_names
from .project_imports import project_import_context


def plain_text_input(value, owner, tree, path, root, imports):
    """True for native string/None reads with no modelled provider replacement."""
    if isinstance(value, ast.Constant) and isinstance(value.value, str):
        return True
    if (
        not isinstance(value, ast.Call)
        or len(value.args) not in (1, 2)
        or value.keywords
        or not all(
            isinstance(arg, ast.Constant) and isinstance(arg.value, str)
            for arg in value.args
        )
    ):
        return False
    qualified = imports.resolved_import(owner, _dotted(value.func) or "")
    if qualified not in {"flask.request.args.get", "os.getenv", "os.environ.get"}:
        return False
    if not root:
        return False
    context = project_import_context(tree, path, root)
    if context is None:
        return False
    key = ("native text", qualified)
    if key in context.provider_results:
        return context.provider_results[key] and _effects_complete(context)
    if qualified.partition(".")[0] in context.modules or not provider_is_unshadowed(
        qualified, path, root
    ):
        return False
    if not whole_project_provider_is_stable(context, qualified):
        return False
    # os.getenv delegates to os.environ.get, whose replacement changes its type.
    if qualified.startswith("os.") and not whole_project_provider_is_stable(
        context, "os.environ.get"
    ):
        return False
    # A custom Flask request object can replace the native argument lookup.
    hooks = {"request_class", "parameter_storage_class", "args", "get"}
    if qualified == "flask.request.args.get":
        for parsed in context.trees.values():
            writes, computed = attribute_write_names(parsed)
            if computed or writes & hooks:
                return False
            if any(
                isinstance(n, ast.ClassDef) and hooks.intersection(scope_bindings(n))
                for n in ast.walk(parsed)
            ):
                return False
    context.provider_results[key] = True
    return True


def whole_project_provider_is_stable(context, qualified):
    """Check effects including sibling entry points in a validated inventory."""
    if context is None or not context.complete:
        return False
    key = ("all provider effects", qualified)
    if key not in context.provider_results:
        names = context.qualified_names(qualified)
        context.provider_results[key] = all(
            _provider_effects(names, parsed, context.local_symbols(path, names))
            for path, parsed in context.trees.items()
        )
    return context.provider_results[key] and _effects_complete(context)


def _effects_complete(context):
    return all(
        (effects := _effects(tree)) is not None and effects.complete
        for tree in context.trees.values()
    )
