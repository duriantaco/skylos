"""CommonJS ``module.exports`` and ``exports.*`` declaration export marking."""

from __future__ import annotations

from skylos.visitors.base import Definition

from .core_scopes import is_js_identifier


def _step_cjs_member(core, curr) -> tuple[str | None, object | None]:
    from .core import _unwrap_expr_wrappers

    if curr.type == "member_expression":
        prop = curr.child_by_field_name("property")
        if prop is None or prop.type != "property_identifier":
            return None, None
        return core._get_text(prop), _unwrap_expr_wrappers(curr.child_by_field_name("object"))
    if curr.type == "subscript_expression":
        key = core._static_subscript_string(curr.child_by_field_name("index"))
        if not key or not is_js_identifier(key):
            return None, None
        return key, _unwrap_expr_wrappers(curr.child_by_field_name("object"))
    return None, None


def _cjs_member_path(core, node) -> tuple[str, ...] | None:
    from .core import _unwrap_expr_wrappers

    parts: list[str] = []
    curr = _unwrap_expr_wrappers(node)
    for _ in range(4):
        if curr is None:
            return None
        if curr.type == "identifier":
            return (core._get_text(curr), *reversed(parts))
        segment, next_node = _step_cjs_member(core, curr)
        if segment is None:
            return None
        parts.append(segment)
        curr = next_node
    return None


def _cjs_export_kind(core, left) -> str | None:
    path = _cjs_member_path(core, left)
    if path == ("module", "exports"):
        return "default"
    if path is not None and len(path) == 3 and path[:2] == ("module", "exports"):
        return path[2]
    if path is not None and len(path) == 2 and path[0] == "exports":
        return path[1]
    return None


def _unwrap_cjs_assignment(core, expr):
    from .core import _unwrap_expr_wrappers

    targets: list[str] = []
    curr = _unwrap_expr_wrappers(expr)
    while curr is not None and curr.type == "assignment_expression":
        kind = _cjs_export_kind(core, curr.child_by_field_name("left"))
        if kind is not None:
            targets.append(kind)
        curr = _unwrap_expr_wrappers(curr.child_by_field_name("right"))
    return targets, curr


def _find_existing_class_def(core, class_name: str, span: tuple[int, int]):
    for defn in core._top_level_defs.get(class_name, ()):
        if defn.type == "class" and defn.decl_span == span:
            return defn
    return None


def _mark_default_export_factor(core, local_name: str) -> None:
    for defn in core._top_level_defs.get(local_name, ()):
        if defn.type in {"function", "class", "variable"}:
            if "default_export" not in defn.confidence_factors:
                defn.confidence_factors.append("default_export")


def _register_cjs_exported_class(
    core, class_node, statement, *, exported_name: str, from_default_object: bool = False
) -> None:
    name_node = class_node.child_by_field_name("name")
    if name_node is None:
        return
    class_name = core._get_text(name_node)
    span = (name_node.start_byte, name_node.end_byte)
    existing = _find_existing_class_def(core, class_name, span)
    if existing is None:
        core._class_names.add(class_name)
        defn = Definition(
            class_name, "class", core.file_path, name_node.start_point[0] + 1
        )
        defn.decl_span = span
        defn.is_exported = True
        defn.exported_names.add(exported_name)
        core._apply_def_signals(defn, statement, is_ambient=False, extra_signal=None)
        core.defs.append(defn)
        core._top_level_defs.setdefault(class_name, []).append(defn)
        core._mark_class_methods_exported(class_name)
    else:
        existing.is_exported = True
        existing.exported_names.add(exported_name)
    if exported_name == "default":
        core._default_exported_names.add(class_name)
    elif from_default_object:
        _mark_default_export_factor(core, class_name)


def _apply_cjs_ident_export(
    core,
    ident_node,
    statement,
    *,
    exported_name: str,
    import_bindings: set[str],
    from_default_object: bool = False,
) -> None:
    local_name = core._get_text(ident_node)
    if local_name not in core._top_level_defs or local_name in import_bindings:
        return
    core._mark_local_exported(local_name, statement, exported_name=exported_name)
    if exported_name in {local_name, "default"}:
        core._suppressed_export_ref_ids.add(ident_node.id)
    if exported_name == "default":
        core._default_exported_names.add(local_name)
    elif from_default_object:
        _mark_default_export_factor(core, local_name)


def _apply_cjs_object_pair(
    core, pair, statement, import_bindings: set[str]
) -> None:
    from .core import _unwrap_expr_wrappers

    key_node = pair.child_by_field_name("key")
    val_node = _unwrap_expr_wrappers(pair.child_by_field_name("value"))
    if key_node is None or val_node is None:
        return
    prop_name = (
        core._get_text(key_node)
        if key_node.type == "property_identifier"
        else core._static_string_literal(key_node)
    )
    if not prop_name or not is_js_identifier(prop_name):
        return
    if val_node.type == "identifier":
        _apply_cjs_ident_export(
            core,
            val_node,
            statement,
            exported_name=prop_name,
            import_bindings=import_bindings,
            from_default_object=True,
        )
    elif val_node.type == "class":
        _register_cjs_exported_class(
            core,
            val_node,
            statement,
            exported_name=prop_name,
            from_default_object=True,
        )


def _apply_cjs_object_export(
    core, obj_node, statement, import_bindings: set[str]
) -> None:
    for child in obj_node.named_children:
        if child.type == "shorthand_property_identifier":
            _apply_cjs_ident_export(
                core,
                child,
                statement,
                exported_name=core._get_text(child),
                import_bindings=import_bindings,
                from_default_object=True,
            )
        elif child.type == "pair":
            _apply_cjs_object_pair(core, child, statement, import_bindings)


def _apply_cjs_rhs(
    core, rhs, targets: list[str], statement, import_bindings: set[str]
) -> None:
    if rhs.type == "identifier":
        for exported_name in targets:
            _apply_cjs_ident_export(
                core,
                rhs,
                statement,
                exported_name=exported_name,
                import_bindings=import_bindings,
            )
    elif rhs.type == "class":
        for exported_name in targets:
            _register_cjs_exported_class(
                core, rhs, statement, exported_name=exported_name
            )
    elif rhs.type == "object" and "default" in targets:
        _apply_cjs_object_export(core, rhs, statement, import_bindings)


def apply_commonjs_exports(core) -> None:
    """Mark locally declared symbols and class expressions exported via CommonJS."""
    if not core.root_node or b"exports" not in core.source:
        return
    import_bindings = core._import_binding_names()
    if {"module", "exports"} & (set(core._top_level_defs) | import_bindings):
        return
    for statement in core.root_node.named_children:
        if statement.type != "expression_statement":
            continue
        expr = next(
            (child for child in statement.named_children if child.type != "comment"),
            None,
        )
        targets, rhs = _unwrap_cjs_assignment(core, expr)
        if targets and rhs is not None:
            _apply_cjs_rhs(core, rhs, targets, statement, import_bindings)
