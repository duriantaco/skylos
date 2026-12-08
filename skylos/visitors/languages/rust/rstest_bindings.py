"""Calls introduced by local rstest parameter injection."""

from .core import use_tree_leaves
from .module_paths import _outer_attributes

_RSTEST = ("rstest", "rstest")
_FIXTURE = ("rstest", "fixture")
_APPLY = ("rstest_reuse", "apply")
_MACROS = {_RSTEST, _FIXTURE, _APPLY}


def _text(node):
    return node.text.decode("utf-8", "replace").removeprefix("r#")


def _scope_uses(scope):
    aliases = {}
    local_modules = set()
    for item in scope.named_children:
        if item.type == "mod_item":
            name = item.child_by_field_name("name")
            if name is not None:
                local_modules.add(_text(name))
        if item.type != "use_declaration":
            continue
        name = item.child_by_field_name("argument")
        if name is None:
            continue
        for local, _, path in use_tree_leaves(_text(name)):
            aliases.setdefault(local, set()).add(path)
    return aliases, local_modules


def _attribute_path(attribute):
    children = attribute.named_children
    text = _text(children[0]) if children else ""
    return tuple(segment.strip().removeprefix("r#") for segment in text.split("::"))


def _identity(path, aliases, local_modules):
    if path[0] in local_modules:
        return None
    matches = aliases.get(path[0])
    if matches is not None:
        if len(matches) != 1:
            return None
        path = (*next(iter(matches)), *path[1:])
    return path if path in _MACROS else None


def _resolved_attributes(node, aliases, local_modules):
    return {
        _identity(_attribute_path(attribute), aliases, local_modules)
        for attribute in _outer_attributes(node)
    }


def _fixture_names(scope, aliases, local_modules):
    return {
        _text(name)
        for item in scope.named_children
        if item.type == "function_item"
        and _FIXTURE in _resolved_attributes(item, aliases, local_modules)
        and (name := item.child_by_field_name("name")) is not None
    }


def _parameter_fixture(parameter, attrs):
    pattern = parameter.child_by_field_name("pattern")
    if pattern is None or pattern.type != "identifier":
        return ""
    name = _text(pattern)
    for attr in attrs:
        path = _attribute_path(attr)
        if path in {("case",), ("values",)}:
            return ""
        if path == ("from",):
            tree = attr.named_children[-1]
            names = [node for node in tree.named_children if node.type == "identifier"]
            return _text(names[0]) if len(names) == 1 else ""
    return name


def _injected_fixtures(function, fixtures):
    parameters = function.child_by_field_name("parameters")
    if parameters is None:
        return ()
    names = []
    for param in parameters.named_children:
        if param.type == "parameter":
            name = _parameter_fixture(param, list(_outer_attributes(param)))
            if name in fixtures:
                names.append(name)
    return names


def local_fixture_effects(function, cache):
    """Whether a function is an rstest test and the local fixtures it calls."""
    scope = function.parent
    if scope.id not in cache:
        aliases, local_modules = _scope_uses(scope)
        cache[scope.id] = aliases, local_modules, _fixture_names(scope, aliases, local_modules)
    aliases, local_modules, fixtures = cache[scope.id]
    attrs = _resolved_attributes(function, aliases, local_modules)
    called = _injected_fixtures(function, fixtures) if _RSTEST in attrs else ()
    return bool(attrs & {_RSTEST, _APPLY}), called
