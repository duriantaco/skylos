"""Polarity-sound AST proofs for GitHub Actions ``if:`` conditions in OIDC checks."""

from __future__ import annotations

import json
from typing import Any, Callable

from skylos.rules.config.cicd.actions_expressions import (
    Comparison,
    ExpressionError,
    Invoke,
    Logical,
    Negation,
    Node,
    Reference,
    Value,
    parse_expression,
)
from skylos.rules.config.cicd.ai_agent_expressions import (
    EvalContext,
    TRUSTED_ASSOCIATIONS,
    condition_source,
    evaluate as eval_actor_condition,
    parse_condition,
)

_MAX_CONDITION_LENGTH = 4096
_MAX_PROOF_DEPTH = 50
_PROTECTED_BRANCHES = frozenset({"main", "master", "prod", "production", "release"})
_PROTECTED_REFS = frozenset(f"refs/heads/{name}" for name in _PROTECTED_BRANCHES)
_AI_EVAL_EVENTS = frozenset({"pull_request_target", "issue_comment"})
_PR_ASSOC_PATHS = frozenset(
    {
        "github.event.pull_request.author_association",
        "github.event.comment.author_association",
        "github.event.issue.author_association",
    }
)
_ACTOR_KEYS = frozenset(
    {
        "github.actor",
        "github.actor_id",
        "github.triggering_actor",
        "github.event.sender.login",
        "github.event.sender.id",
    }
)


def _never(_job: str) -> bool:
    return False


def _parse_if_ast(raw_if: Any) -> Node | None:
    if isinstance(raw_if, str) and len(raw_if) > _MAX_CONDITION_LENGTH:
        return None
    source = condition_source(raw_if)
    if source is None or not source.strip():
        return None
    try:
        return parse_expression(source)
    except (ExpressionError, RecursionError):
        return None


def _is_falsy_literal(node: Node) -> bool:
    return isinstance(node, Value) and node.value in (False, None, "", 0, 0.0)


def _combine_logical(op: str, left: bool, right: bool, truthy: bool) -> bool:
    if op == "&&":
        return (left or right) if truthy else (left and right)
    return (left and right) if truthy else (left or right)


def _prove_tree(
    node: Node,
    atom_prover: Callable[[Node, bool], bool],
    *,
    truthy: bool = True,
    depth: int = 0,
) -> bool:
    if depth >= _MAX_PROOF_DEPTH:
        return False
    if truthy and _is_falsy_literal(node):
        return True
    if isinstance(node, Negation):
        return _prove_tree(node.operand, atom_prover, truthy=not truthy, depth=depth + 1)
    if isinstance(node, Logical) and node.operator in {"&&", "||"}:
        left = _prove_tree(node.left, atom_prover, truthy=truthy, depth=depth + 1)
        right = _prove_tree(node.right, atom_prover, truthy=truthy, depth=depth + 1)
        return _combine_logical(node.operator, left, right, truthy)
    return atom_prover(node, truthy)


def _literal_string(node: Node) -> str | None:
    return node.value if isinstance(node, Value) and isinstance(node.value, str) else None


def _from_json_string_list(node: Node) -> list[str] | None:
    if not isinstance(node, Invoke) or node.name != "fromjson" or len(node.arguments) != 1:
        return None
    raw = _literal_string(node.arguments[0])
    if raw is None:
        return None
    try:
        parsed = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(parsed, list) or not parsed:
        return None
    return parsed if all(isinstance(item, str) for item in parsed) else None


def _contains_json_list_ref(node: Node) -> tuple[list[str], str] | None:
    if not isinstance(node, Invoke) or node.name != "contains" or len(node.arguments) != 2:
        return None
    items = _from_json_string_list(node.arguments[0])
    needle = node.arguments[1]
    if not items or not isinstance(needle, Reference):
        return None
    key = needle.key()
    return (items, key) if key is not None else None


def _ref_equals_str(left: Node, right: Node, ref_key: str) -> str | None:
    if isinstance(left, Reference) and left.key() == ref_key:
        return _literal_string(right)
    if isinstance(right, Reference) and right.key() == ref_key:
        return _literal_string(left)
    return None


def _atom_blocks_event(node: Node, truthy: bool, event_name: str) -> bool:
    target = event_name.lower()
    if isinstance(node, Comparison) and node.operator in {"==", "!="}:
        compared = _ref_equals_str(node.left, node.right, "github.event_name")
        if compared is None:
            return False
        equals_held = (node.operator == "==") == truthy
        return (compared.lower() != target) if equals_held else (compared.lower() == target)
    if not truthy:
        return False
    contained = _contains_json_list_ref(node)
    if contained is None or contained[1] != "github.event_name":
        return False
    return target not in {item.lower() for item in contained[0]}


def _is_protected_branch_name(name: str) -> bool:
    lower = name.lower()
    return lower in _PROTECTED_BRANCHES or lower.startswith("release/")


def _is_protected_ref_comparison(node: Comparison, truthy: bool) -> bool:
    if (node.operator == "==") != truthy:
        return False
    ref_val = _ref_equals_str(node.left, node.right, "github.ref")
    if ref_val is not None:
        lower = ref_val.lower()
        return lower in _PROTECTED_REFS or lower.startswith("refs/heads/release/")
    name_val = _ref_equals_str(node.left, node.right, "github.ref_name")
    return name_val is not None and _is_protected_branch_name(name_val)


def _is_protected_ref_invoke(node: Invoke) -> bool:
    if node.name == "startswith" and len(node.arguments) == 2:
        ref, prefix = node.arguments[0], _literal_string(node.arguments[1])
        return (
            isinstance(ref, Reference)
            and ref.key() == "github.ref"
            and prefix is not None
            and prefix.lower().startswith("refs/heads/release/")
        )
    contained = _contains_json_list_ref(node)
    if contained is None or contained[1] != "github.ref_name":
        return False
    return all(_is_protected_branch_name(item) for item in contained[0])


def _atom_gates_protected_ref(node: Node, truthy: bool) -> bool:
    if isinstance(node, Comparison) and node.operator in {"==", "!="}:
        return _is_protected_ref_comparison(node, truthy)
    if truthy and isinstance(node, Invoke):
        return _is_protected_ref_invoke(node)
    return False


def _is_same_repo_comparison(node: Comparison, truthy: bool) -> bool:
    equals_held = (node.operator == "==") == truthy
    left, right = node.left, node.right
    if isinstance(left, Reference) and isinstance(right, Reference):
        keys = {left.key(), right.key()}
        if keys == {"github.event.pull_request.head.repo.full_name", "github.repository"}:
            return equals_held
    if isinstance(left, Reference) and left.key() == "github.event.pull_request.head.repo.fork":
        return isinstance(right, Value) and (right.value is False) == equals_held
    if isinstance(right, Reference) and right.key() == "github.event.pull_request.head.repo.fork":
        return isinstance(left, Value) and (left.value is False) == equals_held
    return False


def _is_trusted_actor_comparison(node: Comparison, truthy: bool) -> bool:
    if (node.operator == "==") != truthy:
        return False
    for key in _PR_ASSOC_PATHS:
        val = _ref_equals_str(node.left, node.right, key)
        if val is not None:
            return val.upper() in TRUSTED_ASSOCIATIONS
    for key in _ACTOR_KEYS:
        val = _ref_equals_str(node.left, node.right, key)
        if val is not None and val.strip():
            return True
    return False


def _is_trusted_actor_contains(node: Node) -> bool:
    contained = _contains_json_list_ref(node)
    if contained is None:
        return False
    items, key = contained
    if key in _PR_ASSOC_PATHS:
        return all(item.upper() in TRUSTED_ASSOCIATIONS for item in items)
    if key in _ACTOR_KEYS:
        return all(bool(item.strip()) for item in items)
    return False


def _atom_gates_pr_actor(node: Node, truthy: bool) -> bool:
    if isinstance(node, Reference) and node.key() == "github.event.pull_request.head.repo.fork":
        return not truthy
    if isinstance(node, Comparison) and node.operator in {"==", "!="}:
        return _is_same_repo_comparison(node, truthy) or _is_trusted_actor_comparison(
            node, truthy
        )
    return truthy and _is_trusted_actor_contains(node)


def condition_blocks_event(raw_if: Any, event_name: str) -> bool:
    """Return True when ``raw_if`` provably prevents execution for ``event_name``."""
    ast = _parse_if_ast(raw_if)
    if ast is None:
        return False
    return _prove_tree(ast, lambda n, t: _atom_blocks_event(n, t, event_name))


def condition_gates_actor_or_same_repo(raw_if: Any, event_name: str) -> bool:
    """Return True when ``raw_if`` provably blocks untrusted external actors."""
    if event_name in _AI_EVAL_EVENTS:
        node = parse_condition(raw_if)
        if node is None:
            return False
        ctx = EvalContext(event=event_name, untrusted=True, needs_blocked=_never)
        may_be_true, _may_be_false = eval_actor_condition(node, ctx)
        return not may_be_true
    ast = _parse_if_ast(raw_if)
    if ast is None:
        return False
    return _prove_tree(ast, _atom_gates_pr_actor)


def condition_gates_protected_ref(raw_if: Any) -> bool:
    """Return True when ``raw_if`` provably restricts execution to a protected branch."""
    ast = _parse_if_ast(raw_if)
    if ast is None:
        return False
    return _prove_tree(ast, _atom_gates_protected_ref)
