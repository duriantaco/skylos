"""Upward expression-flow and container-method helpers for TS computed callables."""

from __future__ import annotations

from skylos.core.js_ast import call_arguments, first_call_argument

_CALLABLE_METHODS = frozenset({"call", "apply", "bind"})
_ESCAPING_VALUE_PARENTS = frozenset(
    {"arguments", "return_statement", "yield_expression", "await_expression"}
)
_ARRAY_CALLBACK_METHODS = frozenset(
    {
        "map",
        "forEach",
        "filter",
        "some",
        "every",
        "find",
        "findIndex",
        "findLast",
        "findLastIndex",
        "flatMap",
        "reduce",
        "reduceRight",
        "sort",
    }
)
_ARRAY_EXTRACT_METHODS = frozenset({"at", "pop", "shift"})
_ARRAY_TRANSFORM_METHODS = frozenset(
    {"slice", "concat", "flat", "reverse", "toReversed", "splice", "toSpliced", "values", "entries"}
)
_NON_INVOKING_CONTAINER_METHODS = frozenset(
    {
        "includes",
        "indexOf",
        "lastIndexOf",
        "join",
        "push",
        "unshift",
        "keys",
        "hasOwnProperty",
        "isPrototypeOf",
        "propertyIsEnumerable",
    }
)
_PARAM_WALK_PARENTS = frozenset(
    {
        "formal_parameters",
        "required_parameter",
        "optional_parameter",
        "object_pattern",
        "array_pattern",
        "pair_pattern",
        "assignment_pattern",
        "object_assignment_pattern",
        "rest_pattern",
    }
)
_FUNCTION_SCOPES = frozenset(
    {
        "arrow_function",
        "function_declaration",
        "function_expression",
        "generator_function",
        "generator_function_declaration",
        "method_definition",
        "class_static_block",
    }
)
_NON_ARROW_FNS = frozenset(
    {
        "function_declaration",
        "function_expression",
        "generator_function",
        "generator_function_declaration",
        "method_definition",
    }
)
_PRIMITIVE_NON_CALLABLES = frozenset(
    {"null", "undefined", "number", "string", "template_string", "true", "false", "regex"}
)
FlowTarget = tuple[str, object, str | None]


def unwrap_upward_wrappers(node):
    from .core import _CALL_CALLEE_WRAPPERS

    expr = node
    while expr.parent is not None and expr.parent.type in _CALL_CALLEE_WRAPPERS:
        expr = expr.parent
    return expr


def _is_combinator_parent(core, parent, expr) -> bool:
    if parent.type == "binary_expression":
        op = parent.child_by_field_name("operator")
        op_text = core._get_text(op) if op is not None else ""
        return op_text in {"||", "??"} or (
            op_text == "&&" and parent.child_by_field_name("right") == expr
        )
    if parent.type == "ternary_expression":
        return parent.child_by_field_name("condition") != expr
    return (
        parent.type == "sequence_expression"
        and bool(parent.named_children)
        and parent.named_children[-1] == expr
    )


def unwrap_value_combinators(core, node):
    expr = unwrap_upward_wrappers(node)
    while expr.parent is not None and _is_combinator_parent(core, expr.parent, expr):
        expr = unwrap_upward_wrappers(expr.parent)
    return expr


def static_member_prop(core, node) -> str | None:
    if node.type == "member_expression":
        prop = node.child_by_field_name("property")
        return core._get_text(prop) if prop is not None and prop.type == "property_identifier" else None
    if node.type == "subscript_expression":
        return core._static_subscript_string(node.child_by_field_name("index"))
    return None


def _static_object_key(core, key_node) -> str | None:
    if key_node is None:
        return None
    if key_node.type in {
        "property_identifier",
        "shorthand_property_identifier",
        "shorthand_property_identifier_pattern",
    }:
        return core._get_text(key_node)
    if key_node.type == "computed_property_name":
        inner = next((c for c in key_node.named_children if c.type != "comment"), None)
        return core._static_subscript_string(inner) if inner is not None else None
    return core._static_string_literal(key_node)


def _is_reflect_apply_first_arg(core, expr, parent) -> bool:
    if parent.type != "arguments" or parent.parent is None:
        return False
    call = parent.parent
    if call.type != "call_expression" or first_call_argument(parent) != expr:
        return False
    fn = call.child_by_field_name("function")
    if fn is None or fn.type != "member_expression":
        return False
    obj = fn.child_by_field_name("object")
    prop = fn.child_by_field_name("property")
    return (
        obj is not None
        and prop is not None
        and core._get_text(obj) == "Reflect"
        and core._get_text(prop) == "apply"
    )


def is_direct_callable_use_expr(core, expr) -> bool:
    parent = expr.parent
    if parent is None:
        return False
    ptype = parent.type
    if ptype in _ESCAPING_VALUE_PARENTS:
        return True
    field_matches = {
        "arrow_function": "body",
        "call_expression": "function",
        "new_expression": "constructor",
    }
    if (field_name := field_matches.get(ptype)) is not None:
        return parent.child_by_field_name(field_name) == expr
    if parent.child_by_field_name("object") == expr and static_member_prop(core, parent) in _CALLABLE_METHODS:
        return True
    return _is_reflect_apply_first_arg(core, expr, parent)


class _TargetExtractor:
    @staticmethod
    def _param_default_owner_fn(parent) -> int | None:
        saw_formal = False
        curr = parent
        while curr is not None and curr.type in _PARAM_WALK_PARENTS:
            if curr.type == "formal_parameters":
                saw_formal = True
            curr = curr.parent
        if saw_formal and curr is not None and curr.type in _FUNCTION_SCOPES:
            return curr.id
        return None

    @classmethod
    def rhs_target_pattern(cls, expr, parent, uncalled_fn_ids: frozenset[int]):
        ptype = parent.type
        if ptype == "variable_declarator" and parent.child_by_field_name("value") == expr:
            return parent.child_by_field_name("name")
        is_param_def = (
            ptype in {"required_parameter", "optional_parameter"}
            and parent.child_by_field_name("value") == expr
        )
        is_assign_def = (
            ptype in {"assignment_pattern", "object_assignment_pattern"}
            and parent.child_by_field_name("right") == expr
        )
        if not (is_param_def or is_assign_def):
            return None
        owner_fn_id = cls._param_default_owner_fn(parent)
        if owner_fn_id is not None and owner_fn_id in uncalled_fn_ids:
            return None
        return parent.child_by_field_name("pattern" if is_param_def else "left")

    @staticmethod
    def _root_member_ident(node):
        from .core import _unwrap_expr_wrappers

        curr = _unwrap_expr_wrappers(node)
        for _ in range(16):
            if curr is None:
                return None
            if curr.type == "identifier":
                return curr
            if curr.type in {"member_expression", "subscript_expression"}:
                curr = _unwrap_expr_wrappers(curr.child_by_field_name("object"))
                continue
            return None
        return None

    @classmethod
    def member_assignment_target(cls, core, left, *, in_box: bool) -> list[FlowTarget]:
        from .core import _unwrap_expr_wrappers

        obj = _unwrap_expr_wrappers(left.child_by_field_name("object"))
        prop = static_member_prop(core, left)
        if not in_box and obj is not None and obj.type == "identifier" and prop is not None:
            return [("prop", obj, prop)]
        base = cls._root_member_ident(left)
        return [("box", base, None)] if base is not None else []

    @staticmethod
    def _prop_matches(kname: str | None, box_prop: str | None) -> bool:
        return box_prop is None or kname is None or kname == box_prop

    @classmethod
    def _pair_pattern_targets(cls, core, child, box_prop: str | None) -> list[FlowTarget]:
        from .core import _pattern_bound_identifiers

        kname = _static_object_key(core, child.child_by_field_name("key"))
        if not cls._prop_matches(kname, box_prop):
            return []
        return [
            (tag, ident, None)
            for ident in _pattern_bound_identifiers(child.child_by_field_name("value"))
            for tag in ("val", "box")
        ]

    @classmethod
    def _obj_assign_targets(cls, core, child, box_prop: str | None) -> list[FlowTarget]:
        left = child.child_by_field_name("left")
        if left is None or left.type != "shorthand_property_identifier_pattern":
            return []
        if cls._prop_matches(core._get_text(left), box_prop):
            return [("val", left, None), ("box", left, None)]
        return []

    @classmethod
    def _obj_pattern_child(cls, core, child, box_prop: str | None) -> list[FlowTarget]:
        from .core import _pattern_bound_identifiers

        ctype = child.type
        if ctype == "shorthand_property_identifier_pattern":
            return [("val", child, None), ("box", child, None)] if cls._prop_matches(core._get_text(child), box_prop) else []
        if ctype == "pair_pattern":
            return cls._pair_pattern_targets(core, child, box_prop)
        if ctype == "rest_pattern":
            return [
                ("prop", ident, box_prop) if box_prop is not None else ("box", ident, None)
                for ident in _pattern_bound_identifiers(child)
            ]
        if ctype == "object_assignment_pattern":
            return cls._obj_assign_targets(core, child, box_prop)
        return []

    @staticmethod
    def _ident_pattern_targets(pat, state: tuple[bool, str | None, bool]) -> list[FlowTarget]:
        in_box, box_prop, extracted = state
        if extracted:
            return [("val", pat, None), ("box", pat, None)]
        if in_box and box_prop is not None:
            return [("prop", pat, box_prop)]
        return [("box" if in_box else "val", pat, None)]

    @classmethod
    def _box_pattern_targets(cls, core, pat, box_prop: str | None) -> list[FlowTarget]:
        from .core import _pattern_bound_identifiers

        if pat.type == "object_pattern":
            return [t for c in pat.named_children for t in cls._obj_pattern_child(core, c, box_prop)]
        if pat.type == "array_pattern" and box_prop is None:
            return [(t, ident, None) for ident in _pattern_bound_identifiers(pat) for t in ("val", "box")]
        return []

    @classmethod
    def targets_for_pattern(cls, core, pat, state: tuple[bool, str | None, bool]) -> list[FlowTarget]:
        if pat is None:
            return []
        if pat.type in {"identifier", "shorthand_property_identifier_pattern"}:
            return cls._ident_pattern_targets(pat, state)
        in_box, box_prop, _extracted = state
        return cls._box_pattern_targets(core, pat, box_prop) if in_box else []

    @classmethod
    def _assignment_expr_targets(
        cls, core, parent, state: tuple[bool, str | None, bool]
    ) -> list[FlowTarget]:
        left = parent.child_by_field_name("left")
        if left is not None and left.type in {"member_expression", "subscript_expression"}:
            return cls.member_assignment_target(core, left, in_box=state[0])
        return cls.targets_for_pattern(core, left, state)

    @staticmethod
    def _for_in_targets(parent, expr) -> list[FlowTarget]:
        from .core import _pattern_bound_identifiers

        if parent.type != "for_in_statement" or parent.child_by_field_name("right") != expr:
            return []
        left = parent.child_by_field_name("left")
        return [(t, ident, None) for ident in _pattern_bound_identifiers(left) for t in ("val", "box")]

    @classmethod
    def assigned_targets(
        cls, core, expr, state: tuple[bool, str | None, bool], uncalled_fn_ids: frozenset[int]
    ) -> list[FlowTarget]:
        parent = expr.parent
        if parent is None:
            return []
        if (pat := cls.rhs_target_pattern(expr, parent, uncalled_fn_ids)) is not None:
            return cls.targets_for_pattern(core, pat, state)
        if parent.type == "assignment_expression" and parent.child_by_field_name("right") == expr:
            return cls._assignment_expr_targets(core, parent, state)
        in_box, box_prop, _ = state
        return cls._for_in_targets(parent, expr) if (in_box and box_prop is None) else []


class _ContainerStepper:
    @staticmethod
    def _fn_body_uses_arguments(core, fn_node) -> bool:
        body = fn_node.child_by_field_name("body")
        if body is None:
            return False
        stack = [body]
        while stack:
            node = stack.pop()
            if node is not body and node.type in _NON_ARROW_FNS:
                continue
            if node.type == "identifier" and core._get_text(node) == "arguments":
                return True
            stack.extend(node.named_children)
        return False

    @staticmethod
    def _is_ts_this_param(core, param) -> bool:
        is_ts_param = param.type in {"required_parameter", "optional_parameter"}
        pat = param.child_by_field_name("pattern") if is_ts_param else param
        return pat is not None and (pat.type == "this" or core._get_text(pat) == "this")

    @classmethod
    def _fn_has_runtime_param(cls, core, fn_node) -> bool:
        if fn_node.child_by_field_name("parameter") is not None:
            return True
        params = fn_node.child_by_field_name("parameters")
        if params is None:
            return False
        return any(
            child.type != "comment" and not cls._is_ts_this_param(core, child)
            for child in params.named_children
        )

    @classmethod
    def callback_receives_arg(cls, core, call_node) -> bool:
        from .core import _unwrap_expr_wrappers

        args = call_arguments(call_node.child_by_field_name("arguments"))
        if not args:
            return False
        cb = _unwrap_expr_wrappers(args[0])
        if cb is None or cb.type in _PRIMITIVE_NON_CALLABLES:
            return False
        if cb.type not in {"arrow_function", "function_expression", "generator_function"}:
            return True
        if cls._fn_has_runtime_param(core, cb):
            return True
        return cb.type != "arrow_function" and cls._fn_body_uses_arguments(core, cb)

    @staticmethod
    def _step_spread_container(grand, in_box: bool, box_prop: str | None):
        if grand.type == "array":
            return grand, True, None
        if grand.type == "object":
            return grand, True, (box_prop if in_box else None)
        return None

    @classmethod
    def _step_grand_container(cls, core, expr, parent, in_box: bool, box_prop: str | None):
        grand = parent.parent
        if grand is None:
            return None
        if parent.type == "spread_element":
            return cls._step_spread_container(grand, in_box, box_prop)
        if parent.type == "pair" and grand.type == "object" and parent.child_by_field_name("value") == expr:
            key = _static_object_key(core, parent.child_by_field_name("key"))
            return grand, True, (key if not in_box else None)
        return None

    @classmethod
    def step_enclosing_container(cls, core, expr, in_box: bool, box_prop: str | None):
        parent = expr.parent
        if parent is None:
            return None
        if parent.type == "array":
            return parent, True, None
        if expr.type == "shorthand_property_identifier" and parent.type == "object":
            return parent, True, (core._get_text(expr) if not in_box else None)
        return cls._step_grand_container(core, expr, parent, in_box, box_prop)

    @staticmethod
    def _enclosing_call_for_member(member):
        parent = member.parent
        if (
            parent is not None
            and parent.type == "call_expression"
            and parent.child_by_field_name("function") == member
        ):
            return parent
        return None

    @classmethod
    def _step_array_box_member(cls, core, member, call_node) -> tuple[str, object | None]:
        if call_node is None:
            return "extract", member
        prop = static_member_prop(core, member)
        if prop in _ARRAY_CALLBACK_METHODS:
            return ("callable", None) if cls.callback_receives_arg(core, call_node) else ("dead", None)
        if prop in _NON_INVOKING_CONTAINER_METHODS:
            return "dead", None
        if prop in _ARRAY_EXTRACT_METHODS:
            return "unbox", call_node
        if prop in _ARRAY_TRANSFORM_METHODS:
            return "keep_box", call_node
        return "callable", None

    @classmethod
    def step_box_member(cls, core, expr, box_prop: str | None) -> tuple[str, object | None]:
        parent = expr.parent
        if parent is None or parent.type not in {"member_expression", "subscript_expression"}:
            return "none", None
        if parent.child_by_field_name("object") != expr:
            return "none", None
        member = unwrap_upward_wrappers(parent)
        call_node = cls._enclosing_call_for_member(member)
        if box_prop is not None:
            prop = static_member_prop(core, member)
            if prop is not None and prop != box_prop:
                return "dead", None
            return ("callable", None) if call_node is not None else ("unbox", member)
        return cls._step_array_box_member(core, member, call_node)

    @staticmethod
    def apply_box_action(action: str, nxt, state: tuple):
        _expr, in_box, box_prop, _extracted = state
        if action == "unbox":
            return nxt, False, None, True
        if action == "extract":
            return nxt, in_box, box_prop, True
        if action == "keep_box":
            return nxt, True, None, False
        return None


def analyze_expr_flow(
    core,
    start_node,
    *,
    is_box: bool,
    uncalled_fn_ids: frozenset[int] = frozenset(),
) -> tuple[bool, list[FlowTarget]]:
    """Trace upward value/container flow from ``start_node`` in O(1) AST hops."""
    expr, in_box, box_prop, extracted = start_node, is_box, None, False
    for _ in range(32):
        expr = unwrap_value_combinators(core, expr)
        if (boxed := _ContainerStepper.step_enclosing_container(core, expr, in_box, box_prop)) is not None:
            expr, in_box, box_prop = boxed
            extracted = False
            continue
        if not in_box:
            break
        action, nxt = _ContainerStepper.step_box_member(core, expr, box_prop)
        if action in {"callable", "dead"}:
            return action == "callable", []
        updated = _ContainerStepper.apply_box_action(action, nxt, (expr, in_box, box_prop, extracted))
        if updated is None:
            break
        expr, in_box, box_prop, extracted = updated
    if is_direct_callable_use_expr(core, expr):
        return True, []
    return False, _TargetExtractor.assigned_targets(
        core, expr, (in_box, box_prop, extracted), uncalled_fn_ids
    )


def member_assignment_target(core, left, *, in_box: bool) -> list[FlowTarget]:
    """Return flow targets for an assignment to a member or subscript target."""
    return _TargetExtractor.member_assignment_target(core, left, in_box=in_box)


def unwrap_object_spreads(core, node):
    """Unwrap combinators and enclosing ``{ ...expr }`` spreads."""
    expr = unwrap_value_combinators(core, node)
    for _ in range(8):
        parent = expr.parent
        grand = parent.parent if parent is not None else None
        if (
            parent is not None
            and parent.type == "spread_element"
            and grand is not None
            and grand.type == "object"
        ):
            expr = unwrap_value_combinators(core, grand)
            continue
        break
    return expr


def object_destructure_entries(core, pat) -> tuple[list[tuple[str | None, object]], list[object]]:
    """Extract ``(prop_name_or_none, ident)`` pairs and ``...rest`` idents from an object pattern."""
    from .core import _pattern_bound_identifiers

    pairs: list[tuple[str | None, object]] = []
    rests: list[object] = []
    for child in pat.named_children:
        ctype = child.type
        if ctype == "shorthand_property_identifier_pattern":
            pairs.append((core._get_text(child), child))
        elif ctype == "pair_pattern":
            kname = _static_object_key(core, child.child_by_field_name("key"))
            for ident in _pattern_bound_identifiers(child.child_by_field_name("value")):
                pairs.append((kname, ident))
        elif ctype == "rest_pattern":
            rests.extend(_pattern_bound_identifiers(child))
        elif ctype == "object_assignment_pattern":
            left = child.child_by_field_name("left")
            if left is not None and left.type == "shorthand_property_identifier_pattern":
                pairs.append((core._get_text(left), left))
    return pairs, rests


def rhs_pattern_for_obj(expr, uncalled_fn_ids: frozenset[int]):
    """Return assignment/declarator pattern if ``expr`` is directly bound/assigned."""
    parent = expr.parent
    if parent is None:
        return None
    if (pat := _TargetExtractor.rhs_target_pattern(expr, parent, uncalled_fn_ids)) is not None:
        return pat
    if parent.type == "assignment_expression" and parent.child_by_field_name("right") == expr:
        return parent.child_by_field_name("left")
    return None
