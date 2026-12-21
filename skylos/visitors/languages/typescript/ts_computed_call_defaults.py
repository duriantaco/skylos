"""Callback parameter usage and concrete-argument default suppression for TS callables."""

from __future__ import annotations

from dataclasses import dataclass

from skylos.core.js_ast import call_arguments

from .require_provenance_ast import enclosing_direct_call, is_ident_read
from .ts_private_graph import BindingKey, TsFileClassContext, _LexScope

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
_PROVEN_NON_UNDEFINED_TYPES = frozenset(
    {
        "arrow_function",
        "function_expression",
        "generator_function",
        "class",
        "object",
        "array",
        "regex",
        "number",
        "string",
        "template_string",
        "true",
        "false",
        "new_expression",
    }
)


@dataclass(frozen=True)
class FlowContext:
    uncalled_fn_ids: frozenset[int] = frozenset()
    suppressed_param_ids: frozenset[int] = frozenset()
    node_scopes: dict[int, _LexScope] | None = None


_EMPTY_FLOW_CTX = FlowContext()


def ident_text(core, node) -> str:
    text = core._get_text(node)
    if "\\" in text:
        from .build_configs import _js_unescape

        return _js_unescape(text)
    return text


def is_ts_this_param(core, param) -> bool:
    is_ts_param = param.type in {"required_parameter", "optional_parameter"}
    pat = param.child_by_field_name("pattern") if is_ts_param else param
    return pat is not None and (pat.type == "this" or ident_text(core, pat) == "this")


def in_suppressed_default(node, suppressed_param_ids: frozenset[int]) -> bool:
    if not suppressed_param_ids:
        return False
    curr = node
    while curr is not None and curr.parent is not None:
        parent = curr.parent
        if parent.id in suppressed_param_ids:
            field_name = "right" if parent.type == "assignment_pattern" else "value"
            if parent.child_by_field_name(field_name) == curr:
                return True
        curr = parent
    return False


class CallbackParamChecker:
    """Determine whether an array callback actually reads its element/array parameter."""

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
            if node.type == "identifier" and ident_text(core, node) == "arguments":
                return True
            stack.extend(node.named_children)
        return False

    @staticmethod
    def _param_pattern_and_default(param):
        if param.type in {"required_parameter", "optional_parameter"}:
            return param.child_by_field_name("pattern"), param.child_by_field_name("value")
        if param.type == "assignment_pattern":
            return param.child_by_field_name("left"), param.child_by_field_name("right")
        return param, None

    @staticmethod
    def _runtime_params(core, fn_node) -> list:
        single = fn_node.child_by_field_name("parameter")
        if single is not None:
            return [single]
        params = fn_node.child_by_field_name("parameters")
        if params is None:
            return []
        return [
            child
            for child in params.named_children
            if child.type != "comment" and not is_ts_this_param(core, child)
        ]

    @staticmethod
    def _relevant_indices(method_name: str | None) -> frozenset[int]:
        if method_name in {"reduce", "reduceRight"}:
            return frozenset({0, 1, 3})
        if method_name == "sort":
            return frozenset({0, 1})
        return frozenset({0, 2})

    @staticmethod
    def _classify_param_pat(pat, idx: int, relevant: frozenset[int]) -> tuple[str, object | None]:
        if pat is None:
            return "skip", None
        if pat.type == "rest_pattern":
            inner = next((c for c in pat.named_children if c.type != "comment"), None)
            if inner is not None and inner.type == "identifier":
                return "rest_ident", inner
            return "destructured", None
        if idx not in relevant:
            return "skip", None
        return ("ident", pat) if pat.type == "identifier" else ("destructured", None)

    @classmethod
    def _collect_watched(cls, core, fn_node, method_name: str | None) -> tuple[bool, list, list]:
        relevant = cls._relevant_indices(method_name)
        watched: list = []
        defaults: list = []
        for idx, param in enumerate(cls._runtime_params(core, fn_node)):
            pat, default = cls._param_pattern_and_default(param)
            if default is not None:
                defaults.append(default)
            tag, ident = cls._classify_param_pat(pat, idx, relevant)
            if tag == "destructured":
                return True, [], []
            if tag in {"ident", "rest_ident"} and ident is not None:
                watched.append(ident)
            if tag == "rest_ident":
                break
        return False, watched, defaults

    @staticmethod
    def _is_direct_eval(node, name: str) -> bool:
        parent = node.parent
        return (
            name == "eval"
            and parent is not None
            and parent.type == "call_expression"
            and parent.child_by_field_name("function") == node
        )

    @classmethod
    def _node_reads_watched(
        cls, core, node, watched_keys: set | None, watched_names: set[str], node_scopes
    ) -> bool:
        if node.type not in {"identifier", "shorthand_property_identifier"} or not is_ident_read(node):
            return False
        name = ident_text(core, node)
        if cls._is_direct_eval(node, name):
            return True
        if watched_keys is not None:
            key = TsFileClassContext.resolve_name(node_scopes.get(node.id), name)
            return key in watched_keys
        return name in watched_names

    @staticmethod
    def _watched_param_keys(core, fn_node, watched: list, node_scopes) -> set | None:
        if node_scopes is None:
            return None
        fn_scope = node_scopes.get(fn_node.id)
        if fn_scope is None:
            return None
        return {
            key
            for param in watched
            if (key := fn_scope.bindings.get(ident_text(core, param))) is not None
        }

    @classmethod
    def _body_reads_watched(
        cls, core, fn_node, watched: list, defaults: list, node_scopes
    ) -> bool:
        roots = [n for n in (fn_node.child_by_field_name("body"), *defaults) if n is not None]
        if not roots or not watched:
            return False
        watched_keys = cls._watched_param_keys(core, fn_node, watched, node_scopes)
        watched_names = {ident_text(core, p) for p in watched}
        stack = list(roots)
        while stack:
            node = stack.pop()
            if core._in_dead_branch(node):
                continue
            if cls._node_reads_watched(core, node, watched_keys, watched_names, node_scopes):
                return True
            stack.extend(node.named_children)
        return False

    @classmethod
    def receives_arg(
        cls, core, call_node, method_name: str | None = None, node_scopes=None
    ) -> bool:
        from .core import _unwrap_expr_wrappers

        args = call_arguments(call_node.child_by_field_name("arguments"))
        if not args:
            return False
        cb = _unwrap_expr_wrappers(args[0])
        if cb is None or cb.type in _PRIMITIVE_NON_CALLABLES:
            return False
        if cb.type not in {"arrow_function", "function_expression", "generator_function"}:
            return True
        if cb.type != "arrow_function" and cls._fn_body_uses_arguments(core, cb):
            return True
        destructured, watched, defaults = cls._collect_watched(core, cb, method_name)
        if destructured:
            return True
        return cls._body_reads_watched(core, cb, watched, defaults, node_scopes)


class DefaultParamSuppressor:
    """Identify local parameter defaults guaranteed to be overridden by concrete args."""

    def __init__(self, builder) -> None:
        self.b = builder
        self.core = builder.core

    def _binary_non_undefined(
        self,
        expr,
        depth: int,
        seen: frozenset[BindingKey],
        reject_null: bool = False,
    ) -> bool:
        op_node = expr.child_by_field_name("operator")
        op = self.core._get_text(op_node) if op_node is not None else ""
        if op == "??":
            return self._is_non_undefined(
                expr.child_by_field_name("left"), depth + 1, seen, reject_null=True
            ) or self._is_non_undefined(
                expr.child_by_field_name("right"), depth + 1, seen, reject_null=reject_null
            )
        if op == "||":
            return self._is_non_undefined(
                expr.child_by_field_name("right"), depth + 1, seen, reject_null=reject_null
            )
        if op == "&&":
            return self._is_non_undefined(
                expr.child_by_field_name("left"), depth + 1, seen, reject_null=reject_null
            ) and self._is_non_undefined(
                expr.child_by_field_name("right"), depth + 1, seen, reject_null=reject_null
            )
        return True

    def _ident_non_undefined(
        self,
        expr,
        depth: int,
        seen: frozenset[BindingKey],
        reject_null: bool = False,
    ) -> bool:
        key = self.b._resolve_ident(expr)
        if key is None or key in seen or key in self.b.reassigned_keys:
            return False
        if self.b.decl_kinds.get(key) in {"fn", "class"}:
            return True
        init = self.b.single_init.get(key)
        return init is not None and self._is_non_undefined(
            init, depth + 1, seen | {key}, reject_null=reject_null
        )

    def _unary_non_undefined(
        self,
        expr,
        _depth: int,
        _seen: frozenset[BindingKey],
        _reject_null: bool = False,
    ) -> bool:
        op = expr.child_by_field_name("operator")
        return op is not None and self.core._get_text(op) != "void"

    def _ternary_non_undefined(
        self,
        expr,
        depth: int,
        seen: frozenset[BindingKey],
        reject_null: bool = False,
    ) -> bool:
        return self._is_non_undefined(
            expr.child_by_field_name("consequence"), depth + 1, seen, reject_null=reject_null
        ) and self._is_non_undefined(
            expr.child_by_field_name("alternative"), depth + 1, seen, reject_null=reject_null
        )

    def _seq_non_undefined(
        self,
        expr,
        depth: int,
        seen: frozenset[BindingKey],
        reject_null: bool = False,
    ) -> bool:
        return bool(expr.named_children) and self._is_non_undefined(
            expr.named_children[-1], depth + 1, seen, reject_null=reject_null
        )

    def _is_non_undefined(
        self,
        node,
        depth: int,
        seen: frozenset[BindingKey],
        reject_null: bool = False,
    ) -> bool:
        from .core import _unwrap_expr_wrappers

        if depth > 12:
            return False
        expr = _unwrap_expr_wrappers(node)
        if expr is None:
            return False
        if expr.type == "null":
            return not reject_null
        if expr.type in _PROVEN_NON_UNDEFINED_TYPES:
            return True
        handler = {
            "unary_expression": self._unary_non_undefined,
            "binary_expression": self._binary_non_undefined,
            "ternary_expression": self._ternary_non_undefined,
            "sequence_expression": self._seq_non_undefined,
            "identifier": self._ident_non_undefined,
        }.get(expr.type)
        return handler(expr, depth, seen, reject_null) if handler is not None else False

    def _call_supplies_non_undefined(self, call_node, param_idx: int) -> bool:
        args = call_arguments(call_node.child_by_field_name("arguments"))
        if param_idx >= len(args):
            return False
        if any(arg.type == "spread_element" for arg in args[: param_idx + 1]):
            return False
        return self._is_non_undefined(args[param_idx], 0, frozenset())

    def _direct_calls_for_reads(self, reads: list) -> list | None:
        calls: list = []
        for read_node in reads:
            call = enclosing_direct_call(read_node)
            if call is None:
                return None
            calls.append(call)
        return calls

    def _fn_inner_name_reads(self, fn_node) -> list:
        if fn_node.type not in {"function_expression", "generator_function"}:
            return []
        name_node = fn_node.child_by_field_name("name")
        inner_scope = self.b.node_scopes.get(fn_node.id)
        if name_node is None or inner_scope is None:
            return []
        inner_key = inner_scope.bindings.get(ident_text(self.core, name_node))
        return list(self.b.reads_by_key.get(inner_key, ())) if inner_key is not None else []

    def _direct_call_sites(self, fn_node, fkey: BindingKey | None) -> list | None:
        if fkey is None:
            iife = enclosing_direct_call(fn_node)
            return [iife] if iife is not None else None
        if fkey in self.b.exported_keys or fkey in self.b.reassigned_keys:
            return None
        reads = list(self.b.reads_by_key.get(fkey, ())) + self._fn_inner_name_reads(fn_node)
        return self._direct_calls_for_reads(reads) if reads else None

    @staticmethod
    def _param_has_default(child) -> bool:
        if child.type == "assignment_pattern":
            return True
        return (
            child.type in {"required_parameter", "optional_parameter"}
            and child.child_by_field_name("value") is not None
        )

    def _collect_fn_suppressed(self, fn_node, calls: list, suppressed: set[int]) -> None:
        params = fn_node.child_by_field_name("parameters")
        if params is None:
            return
        runtime_idx = 0
        for child in params.named_children:
            if child.type == "comment" or is_ts_this_param(self.core, child):
                continue
            if child.type == "rest_pattern":
                break
            if self._param_has_default(child) and all(
                self._call_supplies_non_undefined(call, runtime_idx) for call in calls
            ):
                suppressed.add(child.id)
            runtime_idx += 1

    def compute(self, uncalled_fn_ids: frozenset[int]) -> frozenset[int]:
        suppressed: set[int] = set()
        for fid, fn_node in self.b.fn_nodes_by_id.items():
            if fid in uncalled_fn_ids:
                continue
            if (calls := self._direct_call_sites(fn_node, self.b.local_fn_by_node.get(fid))):
                self._collect_fn_suppressed(fn_node, calls, suppressed)
        for fn_node in self.b.iife_fn_nodes:
            if fn_node.id in self.b.fn_nodes_by_id or fn_node.id in uncalled_fn_ids:
                continue
            if (calls := self._direct_call_sites(fn_node, None)):
                self._collect_fn_suppressed(fn_node, calls, suppressed)
        return frozenset(suppressed)
