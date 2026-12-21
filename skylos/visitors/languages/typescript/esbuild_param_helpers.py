"""Pure AST helpers for esbuild parameters, array destructuring pulls, and module loaders."""

from __future__ import annotations

from dataclasses import dataclass

from skylos.core.js_ast import (
    first_call_argument,
    is_type_only,
    iter_import_clause_bindings,
)

from .esbuild_scope_helpers import (
    _NODE_MODULE_SPECS,
    _decode_ident,
    _ident,
    _str_val,
    _text,
)
from .esbuild_static import _unwrap, decode_js_ident

_DEFINED_PROP = object()
_MAX_PATTERN_STEPS = 256
_MAX_DEFINEDNESS_DEPTH = 16
_DEFINITE_DEFINED_TYPES = frozenset(
    {
        "string",
        "template_string",
        "number",
        "true",
        "false",
        "null",
        "regex",
        "object",
        "array",
        "new_expression",
        "class",
        "arrow_function",
        "function_expression",
        "function",
        "generator_function",
        "function_declaration",
        "generator_function_declaration",
    }
)
_DEFINED_UNARY_OPS = frozenset({"!", "+", "-", "~", "typeof", "delete"})
_SHORT_CIRCUIT_BIN_OPS = frozenset({"&&", "||", "??"})
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_LINE_CONT_CHARS = frozenset({"\n", "\r", "\u2028", "\u2029"})


@dataclass
class _PatternMatchCtx:
    """Shared context for iterative destructuring-pattern matching."""

    source: bytes
    is_unshadowed: object
    resolve_const: object
    defaults: list
    pairs: list[tuple[str, object]]
    work: list[tuple[object, object | None, int]]

    def bind_or_descend(self, sub_pat, val_expr, depth: int) -> None:
        if sub_pat is None or val_expr is None:
            return
        if sub_pat.type in {"identifier", "shorthand_property_identifier_pattern"}:
            self.pairs.append((_ident(self.source, sub_pat), val_expr))
        elif sub_pat.type in {"object_pattern", "array_pattern"} and depth < 16:
            self.work.append((sub_pat, val_expr, depth + 1))

    def _apply_supplied(self, sub_pat, supplied, depth: int) -> bool:
        if supplied is _DEFINED_PROP:
            return True
        status = classify_arg_definedness(self.source, supplied, self.is_unshadowed, self.resolve_const)
        if status != "undefined":
            self.bind_or_descend(sub_pat, supplied, depth)
        return status == "defined"

    def apply_slot(
        self, sub_pat, supplied, default_rhs, *, is_known: bool, has_unknown: bool, depth: int
    ) -> None:
        if is_known and supplied is not None and self._apply_supplied(sub_pat, supplied, depth):
            return
        if default_rhs is not None:
            self.defaults.append(default_rhs)
            self.bind_or_descend(sub_pat, default_rhs, depth)
        elif has_unknown and sub_pat is not None and depth < 16:
            if sub_pat.type in {"object_pattern", "array_pattern"}:
                self.work.append((sub_pat, None, depth + 1))

    def match_object(self, pattern, unwrapped, depth: int) -> None:
        is_known = unwrapped is not None and unwrapped.type == "object"
        props, has_unknown = _object_literal_props(self.source, unwrapped) if is_known else ({}, True)
        for child in pattern.named_children:
            entry = _object_pattern_entry(self.source, child)
            if entry is None:
                continue
            key, sub_pat, default_rhs = entry
            supplied = props.get(key) if is_known and key is not None else None
            self.apply_slot(
                sub_pat, supplied, default_rhs,
                is_known=is_known and key is not None, has_unknown=has_unknown or key is None, depth=depth,
            )

    def match_array(self, pattern, unwrapped, depth: int) -> None:
        is_known = unwrapped is not None and unwrapped.type == "array"
        elems, spread_at = _array_literal_elems(unwrapped) if is_known else ({}, 0)
        for idx, sub_pat, default_rhs in _array_pattern_entries(pattern):
            in_spread = not is_known or (spread_at is not None and idx >= spread_at)
            supplied = None if in_spread else elems.get(idx)
            self.apply_slot(
                sub_pat, supplied, default_rhs, is_known=not in_spread, has_unknown=in_spread, depth=depth,
            )


def require_call_callee(source: bytes, node, specs: frozenset[str]):
    """Return the callee identifier of ``fn(<spec>)`` when ``<spec>`` is in ``specs``."""
    node = _unwrap(node)
    if node is None or node.type != "call_expression":
        return None
    fn = _unwrap(node.child_by_field_name("function"))
    if fn is None or fn.type != "identifier":
        return None
    first = first_call_argument(node.child_by_field_name("arguments"))
    if first is None or _str_val(source, first) not in specs:
        return None
    return fn


def _record_module_clause_bindings(
    source: bytes, clause, direct: set[str], namespaces: set[str]
) -> None:
    for binding in iter_import_clause_bindings(source, clause):
        if binding.type_only:
            continue
        local = _decode_ident(binding.local)
        if binding.kind in {"namespace", "default"}:
            namespaces.add(local)
        elif binding.kind == "named" and decode_js_ident(binding.imported) == "createRequire":
            direct.add(local)


def module_create_require_imports(source: bytes, root_node) -> tuple[set[str], set[str]]:
    """Return ``(direct_createRequire, module_namespaces)`` imported from ``module`` / ``node:module``."""
    direct, namespaces = set(), set()
    for stmt in root_node.named_children:
        if stmt.type != "import_statement" or is_type_only(stmt):
            continue
        if _str_val(source, stmt.child_by_field_name("source")) not in _NODE_MODULE_SPECS:
            continue
        for clause in stmt.named_children:
            if clause.type == "import_clause":
                _record_module_clause_bindings(source, clause, direct, namespaces)
    return direct, namespaces


def array_pattern_pulls(pattern) -> int | None:
    """Count required iterator pulls for an ``array_pattern``; ``None`` means unbounded."""
    pulls = 0
    expecting_elem = True
    for child in pattern.children:
        if child.type in {"[", "]", "comment"}:
            continue
        if child.type == ",":
            if expecting_elem:
                pulls += 1
            else:
                expecting_elem = True
            continue
        if child.type == "rest_pattern":
            return None
        pulls += 1
        expecting_elem = False
    return pulls


def _extract_param_parts(source: bytes, param):
    if param.type in {"required_parameter", "optional_parameter"}:
        pat, default = param.child_by_field_name("pattern"), param.child_by_field_name("value")
    elif param.type == "assignment_pattern":
        pat, default = param.child_by_field_name("left"), param.child_by_field_name("right")
    else:
        pat, default = param, None
    if pat is not None and pat.type == "rest_pattern":
        return None, pat, None, True
    if pat is not None and pat.type == "this":
        return "__ts_this__", pat, None, False
    name = _ident(source, pat) if pat is not None and pat.type == "identifier" else None
    return name, pat, default, False


def function_params_info(source: bytes, fn_node) -> list[tuple[str | None, object | None, object | None]]:
    """Return ``(name, pattern, default_expr)`` for positional parameters of ``fn_node``."""
    single = fn_node.child_by_field_name("parameter")
    if single is not None:
        return [(_ident(source, single) if single.type == "identifier" else None, single, None)]
    params = fn_node.child_by_field_name("parameters")
    if params is None:
        return []
    result: list[tuple[str | None, object | None, object | None]] = []
    for child in params.named_children:
        if child.type == "comment":
            continue
        name, pat, default, is_rest = _extract_param_parts(source, child)
        if is_rest:
            break
        if name == "__ts_this__" and not result:
            continue
        result.append((name, pat, default))
    return result


def _object_literal_key(source: bytes, key_node) -> str | None:
    if key_node is None:
        return None
    if key_node.type in {"property_identifier", "identifier"}:
        return decode_js_ident(_text(source, key_node))
    if key_node.type == "computed_property_name":
        inner = next((c for c in key_node.named_children if c.type != "comment"), None)
        return _str_val(source, inner, reject_escapes=True)
    return _str_val(source, key_node, reject_escapes=True)


def _record_obj_literal_child(source: bytes, child, props: dict[str, object]) -> bool:
    if child.type == "pair":
        key = _object_literal_key(source, child.child_by_field_name("key"))
        if key is None:
            props.clear()
            return True
        props[key] = child.child_by_field_name("value")
        return False
    if child.type == "shorthand_property_identifier":
        key = decode_js_ident(_text(source, child))
        if key is None:
            props.clear()
            return True
        props[key] = child
        return False
    if child.type == "method_definition":
        key = _object_literal_key(source, child.child_by_field_name("name"))
        if key is None:
            props.clear()
            return True
        props[key] = _DEFINED_PROP
        return False
    if child.type == "spread_element":
        props.clear()
        return True
    return False


def _object_literal_props(source: bytes, obj_node) -> tuple[dict[str, object], bool]:
    props: dict[str, object] = {}
    has_unknown = False
    for child in obj_node.named_children:
        if child.type != "comment":
            has_unknown |= _record_obj_literal_child(source, child, props)
    return props, has_unknown


def _array_literal_elems(arr_node) -> tuple[dict[int, object], int | None]:
    elems: dict[int, object] = {}
    idx = 0
    expecting = True
    for child in arr_node.children:
        if child.type in {"[", "]", "comment"}:
            continue
        if child.type == ",":
            if expecting:
                idx += 1
            else:
                expecting = True
            continue
        if child.type == "spread_element":
            return elems, idx
        elems[idx] = child
        idx += 1
        expecting = False
    return elems, None


def _object_pattern_entry(source: bytes, child):
    if child.type == "object_assignment_pattern":
        left = child.child_by_field_name("left")
        key = decode_js_ident(_text(source, left)) if left and left.type in {"shorthand_property_identifier_pattern", "identifier"} else None
        return key, left, child.child_by_field_name("right")
    if child.type == "pair_pattern":
        key = _object_literal_key(source, child.child_by_field_name("key"))
        val = child.child_by_field_name("value")
        if val is not None and val.type == "assignment_pattern":
            return key, val.child_by_field_name("left"), val.child_by_field_name("right")
        return key, val, None
    if child.type == "shorthand_property_identifier_pattern":
        return decode_js_ident(_text(source, child)), child, None
    return None


def _array_pattern_entries(pattern) -> list[tuple[int, object, object | None]]:
    entries: list[tuple[int, object, object | None]] = []
    idx = 0
    expecting = True
    for child in pattern.children:
        if child.type in {"[", "]", "comment"}:
            continue
        if child.type == ",":
            if expecting:
                idx += 1
            else:
                expecting = True
            continue
        if child.type == "rest_pattern":
            break
        if child.type == "assignment_pattern":
            entries.append((idx, child.child_by_field_name("left"), child.child_by_field_name("right")))
        else:
            entries.append((idx, child, None))
        idx += 1
        expecting = False
    return entries


def matched_pattern_defaults(
    source: bytes, pattern, value_expr, is_unshadowed, resolve_const=None
) -> tuple[list, list[tuple[str, object]]]:
    """Return ``(default_exprs, bound_pairs)`` triggered by destructuring ``value_expr``."""
    ctx = _PatternMatchCtx(
        source=source,
        is_unshadowed=is_unshadowed,
        resolve_const=resolve_const,
        defaults=[],
        pairs=[],
        work=[(pattern, value_expr, 0)],
    )
    steps = 0
    while ctx.work and steps < _MAX_PATTERN_STEPS:
        pat, val_expr, depth = ctx.work.pop()
        steps += 1
        unwrapped = _unwrap(val_expr) if val_expr is not None else None
        if pat.type == "object_pattern":
            ctx.match_object(pat, unwrapped, depth)
        elif pat.type == "array_pattern":
            ctx.match_array(pat, unwrapped, depth)
    return ctx.defaults, ctx.pairs


def nested_defaults_for_empty_container(pattern, default_expr) -> list:
    """Return nested default RHS expressions executed when an empty literal default is used."""
    unwrapped = _unwrap(default_expr)
    if pattern is None or unwrapped is None:
        return []
    matched = (pattern.type == "object_pattern" and unwrapped.type == "object") or (
        pattern.type == "array_pattern" and unwrapped.type == "array"
    )
    if not matched or any(c.type != "comment" for c in unwrapped.named_children):
        return []
    return matched_pattern_defaults(b"", pattern, default_expr, lambda *_a: False)[0]


def array_literal_min_yields(arr_node) -> int:
    """Return the definite minimum number of values yielded by ``yield* [...]``."""
    count = 0
    expecting = True
    for child in arr_node.children:
        if child.type in {"[", "]", "comment"}:
            continue
        if child.type == ",":
            if expecting:
                count += 1
            else:
                expecting = True
            continue
        if child.type == "spread_element":
            expecting = False
            continue
        count += 1
        expecting = False
    return count


class _StringYields:
    """Exact ECMAScript code-point yield counter for static string and template literals."""

    @staticmethod
    def _parse_hex(body: str, pos: int, width: int) -> tuple[int, int] | None:
        chunk = body[pos : pos + width]
        if len(chunk) == width and all(ch in _HEX_CHARS for ch in chunk):
            return int(chunk, 16), pos + width
        return None

    @staticmethod
    def _parse_unicode(body: str, pos: int) -> tuple[int, int] | None:
        if body[pos : pos + 1] == "{":
            end = body.find("}", pos + 1)
            chunk = body[pos + 1 : end] if end > pos + 1 else ""
            if chunk and all(ch in _HEX_CHARS for ch in chunk):
                val = int(chunk, 16)
                return (val, end + 1) if val <= 0x10FFFF else None
            return None
        return _StringYields._parse_hex(body, pos, 4)

    @staticmethod
    def _decode_escape(body: str, pos: int) -> tuple[int | None, int]:
        if pos >= len(body):
            return None, pos
        ch = body[pos]
        if ch in _LINE_CONT_CHARS:
            nxt = pos + 2 if ch == "\r" and body[pos + 1 : pos + 2] == "\n" else pos + 1
            return None, nxt
        if ch == "x" and (parsed := _StringYields._parse_hex(body, pos + 1, 2)) is not None:
            return parsed
        if ch == "u" and (parsed := _StringYields._parse_unicode(body, pos + 1)) is not None:
            return parsed
        return (0 if ch == "0" else ord(ch)), pos + 1

    @staticmethod
    def count_code_points(body: str) -> int:
        if "\\" not in body:
            return len(body)
        units, pos, end = [], 0, len(body)
        while pos < end:
            if body[pos] == "\\":
                val, pos = _StringYields._decode_escape(body, pos + 1)
                if val is not None:
                    units.append(val)
            else:
                units.append(ord(body[pos]))
                pos += 1
        count, idx = 0, 0
        while idx < len(units):
            pair = (
                0xD800 <= units[idx] <= 0xDBFF
                and idx + 1 < len(units)
                and 0xDC00 <= units[idx + 1] <= 0xDFFF
            )
            idx += 2 if pair else 1
            count += 1
        return count

    @staticmethod
    def _template_yields(source: bytes, node) -> int:
        if not any(c.type == "template_substitution" for c in node.named_children):
            raw = _text(source, node)
            if len(raw) >= 2 and raw[0] == "`" and raw[-1] == "`":
                return _StringYields.count_code_points(raw[1:-1].replace("\r\n", "\n").replace("\r", "\n"))
        return sum(
            _StringYields.count_code_points(_text(source, c).replace("\r\n", "\n").replace("\r", "\n"))
            for c in node.named_children
            if c.type == "string_fragment"
        )

    @staticmethod
    def min_yields(source: bytes, node) -> int:
        if node.type == "string":
            raw = _text(source, node)
            if len(raw) >= 2 and raw[0] in {"'", '"'} and raw[-1] == raw[0]:
                return _StringYields.count_code_points(raw[1:-1])
            return 0
        return _StringYields._template_yields(source, node) if node.type == "template_string" else 0


    @staticmethod
    def resolve_const_node(expr, resolve_const):
        node, seen = _unwrap(expr), set()
        if resolve_const is None:
            return node
        for _ in range(8):
            if node is None or node.type != "identifier" or node.id in seen:
                break
            seen.add(node.id)
            nxt = resolve_const(node)
            if nxt is None or nxt is _DEFINED_PROP:
                break
            node = _unwrap(nxt)
        return node


def static_iterable_min_yields(source: bytes, expr, resolve_const=None) -> int:
    """Return definite minimum yielded values for literal arrays and strings."""
    node = _StringYields.resolve_const_node(expr, resolve_const)
    if node is None:
        return 0
    if node.type == "array":
        return array_literal_min_yields(node)
    return _StringYields.min_yields(source, node) if node.type in {"string", "template_string"} else 0


class _ArgDefinedness:
    """Static three-valued definedness classifier for JS/TS argument expressions."""

    def __init__(self, source: bytes, is_unshadowed, resolve_const) -> None:
        self.source = source
        self.is_unshadowed = is_unshadowed
        self.resolve_const = resolve_const
        self._seen: set[int] = set()

    def _unary(self, expr, _depth: int) -> str:
        op = expr.child_by_field_name("operator")
        op_text = _text(self.source, op) if op is not None else ""
        if op_text == "void":
            return "undefined"
        return "defined" if op_text in _DEFINED_UNARY_OPS else "unknown"

    def _binary(self, expr, depth: int) -> str:
        op = expr.child_by_field_name("operator")
        op_text = _text(self.source, op) if op is not None else ""
        if op_text and op_text not in _SHORT_CIRCUIT_BIN_OPS:
            return "defined"
        if op_text in {"||", "??"} and self.classify(expr.child_by_field_name("right"), depth + 1) == "defined":
            return "defined"
        return "unknown"

    def _ternary(self, expr, depth: int) -> str:
        left = self.classify(expr.child_by_field_name("consequence"), depth + 1)
        right = self.classify(expr.child_by_field_name("alternative"), depth + 1)
        return left if left == right else "unknown"

    def _ident(self, expr, depth: int) -> str:
        if _ident(self.source, expr) == "undefined" and self.is_unshadowed(expr, "undefined"):
            return "undefined"
        if self.resolve_const is None or expr.id in self._seen:
            return "unknown"
        init = self.resolve_const(expr)
        if init is None or init is _DEFINED_PROP:
            return "defined" if init is _DEFINED_PROP else "unknown"
        self._seen.add(expr.id)
        try:
            return self.classify(init, depth + 1)
        finally:
            self._seen.discard(expr.id)

    def classify(self, arg, depth: int = 0) -> str:
        if arg is _DEFINED_PROP:
            return "defined"
        expr = _unwrap(arg) if depth <= _MAX_DEFINEDNESS_DEPTH else None
        if expr is None:
            return "unknown"
        kind = expr.type
        if kind == "undefined":
            return "undefined" if self.is_unshadowed(expr, "undefined") else "unknown"
        if kind in _DEFINITE_DEFINED_TYPES:
            return "defined"
        handler = _DEFINEDNESS_HANDLERS.get(kind)
        return handler(self, expr, depth) if handler is not None else "unknown"


_DEFINEDNESS_HANDLERS = {
    "unary_expression": _ArgDefinedness._unary,
    "binary_expression": _ArgDefinedness._binary,
    "ternary_expression": _ArgDefinedness._ternary,
    "identifier": _ArgDefinedness._ident,
    "shorthand_property_identifier": _ArgDefinedness._ident,
}


def classify_arg_definedness(source: bytes, arg, is_unshadowed, resolve_const=None) -> str:
    """Return ``'undefined'``, ``'defined'``, or ``'unknown'`` for an argument expression."""
    return _ArgDefinedness(source, is_unshadowed, resolve_const).classify(arg)


def is_undefined_arg(source: bytes, arg, is_unshadowed, resolve_const=None) -> bool:
    """Return True when ``arg`` statically evaluates to ``undefined``."""
    return classify_arg_definedness(source, arg, is_unshadowed, resolve_const) == "undefined"
