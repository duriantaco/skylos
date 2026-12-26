"""Proofs used by Python taint summaries and path refutation."""

from __future__ import annotations

import ast
import re

from skylos.rules.danger.never_returns import NEVER_RETURNING_CALLS

TAINT_SQL = 1 << 0
TAINT_CMD = 1 << 1
TAINT_SSRF = 1 << 2
TAINT_PATH = 1 << 3
TAINT_SSTI = 1 << 4
TAINT_CODE = 1 << 5
TAINT_XSS = 1 << 6
TAINT_ALL = (1 << 7) - 1

XSS_SANITIZERS = frozenset(
    {"html.escape", "markupsafe.escape", "django.utils.html.escape"}
)
PATH_SANITIZERS = frozenset({"werkzeug.utils.secure_filename"})
SQL_IDENT_SANITIZERS = frozenset({"psycopg2.sql.Identifier", "psycopg.sql.Identifier"})
URL_QUOTE_SANITIZERS = frozenset()
SAFE_BUILTINS = frozenset({"int", "float", "bool", "len", "abs", "round"})
SAFE_FULL_SANITIZERS = SAFE_BUILTINS | {"uuid.UUID"}
SIDE_EFFECT_VALIDATORS = frozenset()

_IDENTIFIER = re.compile(r"[A-Za-z0-9_-]+\Z")
_QUANTIFIER = re.compile(r"[+*?]|\{[0-9]+(?:,[0-9]*)?\}")
_SAFE_CLASS_TOKENS = frozenset(
    r"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
)
_MAX_PATTERN_LENGTH = 256


def _class_characters_are_safe(source: str, *, allow_dot: bool) -> bool:
    allowed = _SAFE_CLASS_TOKENS | frozenset("-." if allow_dot else "-")
    i = 0
    while i < len(source):
        if source[i] == "\\":
            if i + 1 >= len(source) or source[i + 1] not in (
                {"w", "d", "-"} | ({"."} if allow_dot else set())
            ):
                return False
            i += 2
        elif i + 2 < len(source) and source[i + 1] == "-":
            start, end = ord(source[i]), ord(source[i + 2])
            if end < start or any(
                chr(code) not in allowed for code in range(start, end + 1)
            ):
                return False
            i += 3
        elif source[i] in allowed:
            i += 1
        else:
            return False
    return bool(source)


def _without_anchors(pattern: str) -> str:
    if pattern.startswith(r"\A"):
        pattern = pattern[2:]
    elif pattern.startswith("^"):
        pattern = pattern[1:]
    if pattern.endswith(r"\Z"):
        return pattern[:-2]
    return pattern.removesuffix("$")


def _atom_end(pattern: str, start: int, allow_dot: bool) -> int:
    char = pattern[start]
    if char == "[":
        end = pattern.find("]", start + 1)
        if end > start and _class_characters_are_safe(
            pattern[start + 1 : end], allow_dot=allow_dot
        ):
            return end + 1
    elif char == "\\":
        if pattern[start + 1 : start + 2] in (
            {"w", "d", "-"} | ({"."} if allow_dot else set())
        ):
            return start + 2
    elif char in _SAFE_CLASS_TOKENS or char == "-":
        return start + 1
    return -1


def is_safe_allowlist_regex(pattern: str, *, allow_dot_in_class: bool = False) -> bool:
    """Whether a full match proves the entire string uses a narrow alphabet."""
    if len(pattern) > _MAX_PATTERN_LENGTH:
        return False
    pattern = _without_anchors(pattern)
    if not pattern:
        return False
    if "|" in pattern:
        if pattern.startswith("(?:") and pattern.endswith(")"):
            pattern = pattern[3:-1]
        return all(_IDENTIFIER.fullmatch(alt) for alt in pattern.split("|"))
    start = 0
    while start < len(pattern):
        end = _atom_end(pattern, start, allow_dot_in_class)
        if end < 0:
            return False
        quantifier = _QUANTIFIER.match(pattern, end)
        start = quantifier.end() if quantifier is not None else end
    return True


def regex_cleared_bits(pattern: str, *, anchored_required: bool = False) -> int:
    if anchored_required and (
        not pattern.startswith(r"\A")
        or not pattern.endswith(r"\Z")
        or (
            "|" in pattern
            and not (pattern[2:-2].startswith("(?:") and pattern[2:-2].endswith(")"))
        )
    ):
        return 0
    if is_safe_allowlist_regex(pattern):
        return TAINT_ALL
    if is_safe_allowlist_regex(pattern, allow_dot_in_class=True):
        return TAINT_ALL & ~TAINT_PATH
    return 0


def negated_strip_regex_cleared_bits(pattern: str) -> int:
    if not pattern.startswith("[^"):
        return 0
    end = pattern.find("]", 2)
    if end < 0 or pattern[end + 1 :] not in {"", "+"}:
        return 0
    source = pattern[2:end]
    if _class_characters_are_safe(source, allow_dot=False):
        return TAINT_ALL
    return (
        TAINT_ALL & ~TAINT_PATH
        if _class_characters_are_safe(source, allow_dot=True)
        else 0
    )


def _extract_const_set(node: ast.AST, resolve=None) -> set[object] | None:
    if isinstance(node, ast.Call) and resolve and resolve(node.func) == "frozenset":
        if len(node.args) != 1 or node.keywords:
            return None
        node = node.args[0]
    if isinstance(node, (ast.Set, ast.List, ast.Tuple)):
        items = node.elts
    elif isinstance(node, ast.Dict):
        items = node.keys
    else:
        return None
    if all(isinstance(item, ast.Constant) for item in items):
        return {item.value for item in items}
    return None


def _extract_compiled_regex(node: ast.AST, resolve=None) -> str | None:
    if (
        not isinstance(node, ast.Call)
        or not resolve
        or len(node.args) != 1
        or node.keywords
    ):
        return None
    if resolve(node.func) not in {"re.compile", "regex.compile"}:
        return None
    arg = node.args[0]
    return (
        arg.value
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str)
        else None
    )


def _is_const_value_mapping(node: ast.AST) -> bool:
    if isinstance(node, ast.Dict):
        return bool(node.values) and all(
            isinstance(value, ast.Constant) for value in node.values
        )
    if isinstance(node, (ast.List, ast.Tuple)):
        return bool(node.elts) and all(
            isinstance(value, ast.Constant) for value in node.elts
        )
    return False


def _is_exiting_body(stmts: list[ast.stmt], resolve) -> bool:
    if not stmts:
        return False
    last = stmts[-1]
    if isinstance(last, ast.Expr) and isinstance(last.value, ast.Call):
        return resolve(last.value.func) in NEVER_RETURNING_CALLS
    return isinstance(last, (ast.Return, ast.Raise))


def _is_fixed_host_string(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr) and node.values:
        return _fixed_prefix(node.values[0])
    return (
        isinstance(node, ast.BinOp)
        and isinstance(node.op, ast.Add)
        and _fixed_prefix(node.left)
    )


_HOST_PREFIX = re.compile(r"https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?/")


def _fixed_prefix(node):
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and bool(_HOST_PREFIX.match(node.value))
    )


def _regex_guard_parts(call, compiled_regexes, resolve):
    if call.keywords:
        return None
    provider, _, method = (resolve(call.func) if resolve else "").rpartition(".")
    if provider in {"re", "regex"} and len(call.args) == 2:
        pattern, arg = call.args
        if isinstance(pattern, ast.Constant) and isinstance(pattern.value, str):
            return method, pattern.value, arg
    if isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
        if len(call.args) == 1 and call.func.value.id in compiled_regexes:
            return call.func.attr, compiled_regexes[call.func.value.id], call.args[0]
    return None


def _is_anchored_path_alphabet(pattern: str) -> bool:
    if not pattern.startswith(("^", r"\A")) or not pattern.endswith("$"):
        return False
    body = _without_anchors(pattern)
    if "|" in body and not (body.startswith("(?:") and body.endswith(")")):
        return False
    # Without flags, $ permits one final newline. That cannot add a path segment.
    return is_safe_allowlist_regex(pattern)


def _regex_call_guard(
    call: ast.Call, compiled_regexes: dict[str, str], resolve=None
) -> tuple[str, int] | None:
    parts = _regex_guard_parts(call, compiled_regexes, resolve)
    if parts is not None:
        method, pattern, arg = parts
        if isinstance(arg, ast.Name) and method in {"fullmatch", "match", "search"}:
            bits = regex_cleared_bits(pattern, anchored_required=method != "fullmatch")
            if (
                not bits
                and method != "fullmatch"
                and _is_anchored_path_alphabet(pattern)
            ):
                bits = TAINT_PATH
            return (arg.id, bits) if bits else None
    return None


def _deny_regex_call_guard(call, compiled_regexes, resolve):
    parts = _regex_guard_parts(call, compiled_regexes, resolve)
    if parts is not None:
        method, pattern, arg = parts
        if method == "search" and isinstance(arg, ast.Name):
            bits = negated_strip_regex_cleared_bits(pattern)
            return (arg.id, bits) if bits else None
    return None


def _literal_bits(values) -> int:
    bits = TAINT_ALL
    for value in values:
        if type(value) not in {str, int, bool}:
            return 0
        if isinstance(value, str) and not _IDENTIFIER.fullmatch(value):
            return 0
    return bits


def _membership_values(node, consts, resolve):
    if isinstance(node, ast.Name):
        return consts.get(node.id)
    return _extract_const_set(node, resolve)


def _path_guard(left, right, resolve, roots, canonical_paths):
    if (
        not isinstance(left, ast.Call)
        or not resolve
        or left.keywords
        or len(left.args) != 1
    ):
        return None
    if resolve(left.func) not in {"os.path.commonpath", "posixpath.commonpath"}:
        return None
    operands = left.args[0]
    if not isinstance(operands, (ast.List, ast.Tuple)) or len(operands.elts) != 2:
        return None
    root = (
        right.value
        if isinstance(right, ast.Constant)
        else roots.get(right.id)
        if isinstance(right, ast.Name)
        else None
    )
    if not isinstance(root, str) or not root.startswith("/"):
        return None
    for candidate, base in (operands.elts, reversed(operands.elts)):
        if not isinstance(candidate, ast.Name) or candidate.id not in canonical_paths:
            continue
        if ast.dump(base) == ast.dump(right):
            return candidate.id, TAINT_PATH
    return None


def _compare_guard_bits(
    test,
    consts,
    *,
    negated,
    resolve,
    compiled_regexes,
    match_vars,
    roots,
    canonical_paths,
):
    if len(test.ops) != 1:
        return None
    left, op, right = test.left, test.ops[0], test.comparators[0]
    equal = isinstance(op, ast.NotEq if negated else ast.Eq)
    membership = isinstance(op, ast.NotIn if negated else ast.In)
    if isinstance(right, ast.Constant) and right.value is None:
        nonnull = isinstance(
            op, (ast.Is, ast.Eq) if negated else (ast.IsNot, ast.NotEq)
        )
        if nonnull and isinstance(left, ast.Call):
            return _regex_call_guard(left, compiled_regexes, resolve)
        return (
            match_vars.get(left.id) if nonnull and isinstance(left, ast.Name) else None
        )
    if equal and isinstance(right, ast.Name) and isinstance(left, ast.Constant):
        left, right = right, left
    if isinstance(left, ast.Name):
        values = _membership_values(right, consts, resolve) if membership else None
        if equal and isinstance(right, ast.Constant):
            values = (right.value,)
        if values is not None and (bits := _literal_bits(values)):
            return left.id, bits
    if equal:
        return _path_guard(left, right, resolve, roots, canonical_paths)
    return None


_GUARD_TEST_TYPES = (ast.UnaryOp, ast.BoolOp, ast.Compare, ast.Name, ast.Call)
_SIDE_EFFECT_EXPR_TYPES = (ast.NamedExpr, ast.Await, ast.Yield, ast.YieldFrom)


def _has_side_effect_expr(node: ast.AST) -> bool:
    stack = [node]
    while stack:
        cur = stack.pop()
        cur_type = type(cur)
        if cur_type in _SIDE_EFFECT_EXPR_TYPES:
            return True
        if cur_type in (ast.Name, ast.Constant, ast.Load, ast.Store, ast.Del):
            continue
        stack.extend(ast.iter_child_nodes(cur))
    return False


def _has_call_expr(node: ast.AST) -> bool:
    stack = [node]
    while stack:
        cur = stack.pop()
        cur_type = type(cur)
        if cur_type is ast.Call:
            return True
        if cur_type in (ast.Name, ast.Constant, ast.Load, ast.Store, ast.Del):
            continue
        stack.extend(ast.iter_child_nodes(cur))
    return False


def _dispatch_guard_test(
    test: ast.AST,
    consts: dict[str, set[object]],
    negated: bool,
    options: dict[str, object],
) -> tuple[str, int] | None:
    test_type = type(test)
    if test_type is ast.UnaryOp:
        if not isinstance(test.op, ast.Not):
            return None
        return _guarded_var_and_bits(
            test.operand, consts, negated=not negated, _effects_checked=True, **options
        )
    if test_type is ast.BoolOp:
        return _bool_guard(test, consts, negated, options)
    if test_type is ast.Compare:
        return _compare_guard_bits(test, consts, negated=negated, **options)
    guard = _deny_regex_call_guard if negated else _regex_call_guard
    return guard(test, options["compiled_regexes"], options["resolve"])


def _guarded_var_and_bits(
    test: ast.AST,
    consts: dict[str, set[object]],
    *,
    negated: bool,
    compiled_regexes: dict[str, str] | None = None,
    match_vars: dict[str, tuple[str, int]] | None = None,
    resolve=None,
    roots=None,
    canonical_paths=(),
    _effects_checked: bool = False,
) -> tuple[str, int] | None:
    """A proof implied by the requested boolean edge."""
    test_type = type(test)
    if test_type not in _GUARD_TEST_TYPES:
        return None
    if test_type is ast.Name:
        return None if negated or not match_vars else match_vars.get(test.id)
    if not _effects_checked and _has_side_effect_expr(test):
        return None
    options = dict(
        compiled_regexes=compiled_regexes or {},
        match_vars=match_vars or {},
        resolve=resolve,
        roots=roots or {},
        canonical_paths=canonical_paths,
    )
    return _dispatch_guard_test(test, consts, negated, options)


def _intersect_bool_proofs(proofs):
    if not proofs or any(proof is None for proof in proofs):
        return None
    name, bits = proofs[0]
    for other_name, other_bits in proofs[1:]:
        if name != other_name:
            return None
        bits &= other_bits
    return (name, bits) if bits else None


def _bool_guard(test, consts, negated, options):
    proofs = [
        _guarded_var_and_bits(
            part, consts, negated=negated, _effects_checked=True, **options
        )
        for part in test.values
    ]
    if isinstance(test.op, ast.Or if negated else ast.And):
        for part, proof in zip(test.values, proofs):
            if proof is None and _has_call_expr(part):
                return None
        return next((proof for proof in proofs if proof is not None), None)
    return _intersect_bool_proofs(proofs)
