"""Terraform GitHub OIDC role and trust-scope extraction for cross-layer analysis."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from skylos.rules.config.terraform.iam_common import (
    _action_matches,
    _classify_trust_principal,
    _collect_claim_clauses,
    _is_github_oidc_host,
    _nonempty_condition,
    _normalize_action_list,
)
from skylos.rules.config.terraform.iam_trust import ClaimClause, _github_sub_pattern_risk
from skylos.rules.config.terraform.model import Expression, Project, Resource
from skylos.rules.config.terraform.policy_doc import resolve_iam_policy_document

_GITHUB_OIDC_HOST = "token.actions.githubusercontent.com"
_ROLE_REF_RE = re.compile(
    r"aws_iam_role\.([A-Za-z_][A-Za-z0-9_-]*)(?:\[0\])?\.(?:id|name|arn)\Z"
)
_ENV_SUB_RE = re.compile(r":environment:([^:*?]+)\Z", re.I)


@dataclass(frozen=True)
class GitHubTrustScope:
    allows_any_repo: bool
    allows_any_ref: bool
    allows_pull_request: bool
    allows_default_branch_ref: bool
    allowed_environments: frozenset[str]
    locked_to_environments_only: bool
    sub_patterns: tuple[str, ...]


@dataclass(frozen=True)
class TerraformOidcRole:
    resource_address: str
    role_name: str | None
    role_name_prefix: str | None
    file: str
    line: int
    trust: GitHubTrustScope
    attached_policies: tuple[str, ...]


def _clause_concreteness(clauses: list[ClaimClause]) -> str:
    """Return 'concrete', 'wildcard', or 'unknown' for AND-ed claim clauses."""
    has_unknown = False
    for _, op_kind, values, _, _ in clauses:
        if any(not isinstance(v, str) for v in values):
            has_unknown = True
            continue
        is_like = op_kind == "like"
        if all((not is_like or ("*" not in v and "?" not in v)) and v.strip() for v in values):
            return "concrete"
    return "unknown" if has_unknown else "wildcard"


def _extract_concrete_values(clauses: list[ClaimClause]) -> set[str]:
    result: set[str] = set()
    for _, op_kind, values, _, _ in clauses:
        for val in values:
            if isinstance(val, str) and (
                op_kind != "like" or ("*" not in val and "?" not in val)
            ):
                result.add(val.strip())
    return result


def _record_sub_pattern(
    state: dict[str, Any], val: str, *, is_like: bool, ignore_case: bool
) -> None:
    state["patterns"].append(val)
    risk = _github_sub_pattern_risk(val, is_like=is_like, ignore_case=ignore_case)
    if risk == "cross_repo":
        state["any_repo"] = state["any_ref"] = state["pr"] = state["default_ref"] = True
        state["non_env"] = True
    elif risk == "single_repo_any_ref":
        state["any_ref"] = state["pr"] = state["default_ref"] = True
        state["non_env"] = True
    elif risk == "single_repo_pull_request":
        state["pr"] = True
        state["non_env"] = True
    else:
        env_match = _ENV_SUB_RE.search(val.strip())
        if env_match is not None:
            state["envs"].add(env_match.group(1))
        else:
            state["non_env"] = True
            state["default_ref"] = True


def _clause_sub_scope(clause: ClaimClause) -> dict[str, Any] | None:
    _, op_kind, values, _, ignore_case = clause
    if any(not isinstance(v, str) for v in values):
        return None
    state: dict[str, Any] = {
        "patterns": [],
        "any_repo": False,
        "any_ref": False,
        "pr": False,
        "default_ref": False,
        "envs": set(),
        "non_env": False,
    }
    for val in values:
        _record_sub_pattern(
            state, val, is_like=(op_kind == "like"), ignore_case=ignore_case
        )
    return state


def _intersect_sub_states(states: list[dict[str, Any]]) -> dict[str, Any]:
    env_sets = [st["envs"] for st in states if st["envs"]]
    patterns = [p for st in states for p in st["patterns"]]
    merged = {
        key: all(st[key] for st in states)
        for key in ("any_repo", "any_ref", "pr", "default_ref", "non_env")
    }
    return {
        **merged,
        "patterns": patterns,
        "envs": set.intersection(*env_sets) if env_sets else set(),
    }


def _scan_sub_clauses(sub_clauses: list[ClaimClause]) -> dict[str, Any] | None:
    guarded = [c for c in sub_clauses if c[3]]
    if not guarded:
        return {
            "patterns": [],
            "any_repo": False,
            "any_ref": False,
            "pr": False,
            "default_ref": False,
            "envs": set(),
            "non_env": False,
        }
    clause_states = [_clause_sub_scope(c) for c in guarded]
    if any(st is None for st in clause_states):
        return None
    return _intersect_sub_states([st for st in clause_states if st is not None])


def _apply_repo_only_scope(
    state: dict[str, Any],
    repo_kind: str | None,
    env_clauses: list[ClaimClause],
    ref_clauses: list[ClaimClause],
) -> bool:
    if repo_kind == "unknown":
        return False
    if repo_kind == "wildcard":
        state["any_repo"] = True
    if env_clauses:
        state["envs"].update(_extract_concrete_values(env_clauses))
        return True
    state["non_env"] = True
    state["default_ref"] = True
    if not ref_clauses:
        state["any_ref"] = state["pr"] = True
    return True


def _apply_auxiliary_claim_clauses(
    state: dict[str, Any],
    *,
    has_sub: bool,
    repo_clauses: list[ClaimClause],
    env_clauses: list[ClaimClause],
    ref_clauses: list[ClaimClause],
) -> bool:
    repo_kind = _clause_concreteness(repo_clauses) if repo_clauses else None
    if repo_clauses and not has_sub:
        if not _apply_repo_only_scope(state, repo_kind, env_clauses, ref_clauses):
            return False
    if repo_kind == "concrete":
        state["any_repo"] = False
    if env_clauses and _clause_concreteness(env_clauses) == "concrete":
        state["envs"].update(_extract_concrete_values(env_clauses))
        state["non_env"] = state["any_ref"] = state["pr"] = state["default_ref"] = False
    return True


def _partition_github_clauses(
    clauses: list[ClaimClause], host_l: str
) -> dict[str, list[ClaimClause]]:
    repo_keys = {
        f"{host_l}:repository",
        f"{host_l}:repository_id",
        f"{host_l}:job_workflow_ref",
    }
    groups: dict[str, list[ClaimClause]] = {"sub": [], "repo": [], "env": [], "ref": []}
    for clause in clauses:
        key, _, _, guarded, _ = clause
        if key == f"{host_l}:sub":
            groups["sub"].append(clause)
        elif guarded and key in repo_keys:
            groups["repo"].append(clause)
        elif guarded and key == f"{host_l}:environment":
            groups["env"].append(clause)
        elif guarded and key == f"{host_l}:ref":
            groups["ref"].append(clause)
    return groups


def _parse_github_sub_details(
    clauses: list[ClaimClause], host_l: str = _GITHUB_OIDC_HOST
) -> GitHubTrustScope | None:
    groups = _partition_github_clauses(clauses, host_l)
    sub_clauses = groups["sub"]
    repo_clauses = groups["repo"]
    has_guarded_sub = any(c[3] for c in sub_clauses)
    if not has_guarded_sub and not repo_clauses:
        return GitHubTrustScope(True, True, True, True, frozenset(), False, ())
    state = _scan_sub_clauses(sub_clauses)
    if state is None or not _apply_auxiliary_claim_clauses(
        state,
        has_sub=has_guarded_sub,
        repo_clauses=repo_clauses,
        env_clauses=groups["env"],
        ref_clauses=groups["ref"],
    ):
        return None
    locked_env = bool(state["envs"]) and not (
        state["non_env"] or state["any_repo"] or state["any_ref"]
    )
    return GitHubTrustScope(
        allows_any_repo=state["any_repo"],
        allows_any_ref=state["any_ref"],
        allows_pull_request=state["pr"],
        allows_default_branch_ref=state["default_ref"],
        allowed_environments=frozenset(state["envs"]),
        locked_to_environments_only=locked_env,
        sub_patterns=tuple(state["patterns"]),
    )


def _merge_trust_scopes(scopes: list[GitHubTrustScope]) -> GitHubTrustScope:
    return GitHubTrustScope(
        allows_any_repo=any(s.allows_any_repo for s in scopes),
        allows_any_ref=any(s.allows_any_ref for s in scopes),
        allows_pull_request=any(s.allows_pull_request for s in scopes),
        allows_default_branch_ref=any(s.allows_default_branch_ref for s in scopes),
        allowed_environments=frozenset().union(*(s.allowed_environments for s in scopes)),
        locked_to_environments_only=all(s.locked_to_environments_only for s in scopes),
        sub_patterns=tuple(p for s in scopes for p in s.sub_patterns),
    )


def _matches_role_ref(
    raw_ref: Any, role: Resource, project: Project, other: Resource
) -> bool:
    if isinstance(raw_ref, Expression):
        match = _ROLE_REF_RE.fullmatch(raw_ref.text.strip())
        if match is not None and match.group(1) == role.name:
            return True
    resolved_ref = project.resolve(raw_ref, other)
    role_name = project.resolve(role.attributes.get("name"), role)
    return (
        isinstance(resolved_ref, str)
        and isinstance(role_name, str)
        and resolved_ref == role_name
    )


def _attached_policy_label(project: Project, other: Resource) -> str | None:
    if other.resource_type == "aws_iam_role_policy":
        return f"aws_iam_role_policy.{other.name}"
    if other.resource_type != "aws_iam_role_policy_attachment":
        return None
    arn = project.resolve(other.attributes.get("policy_arn"), other)
    if isinstance(arn, str):
        return arn
    raw_arn = other.attributes.get("policy_arn")
    return raw_arn.text.strip() if isinstance(raw_arn, Expression) else None


def _collect_role_attached_policies(project: Project, role: Resource) -> tuple[str, ...]:
    policies: list[str] = []
    raw_managed = project.resolve(role.attributes.get("managed_policy_arns"), role)
    if isinstance(raw_managed, list):
        policies.extend(item for item in raw_managed if isinstance(item, str))
    for other in project.resources:
        if (
            other.module != role.module
            or project.instance_status(other) == "absent"
            or not _matches_role_ref(other.attributes.get("role"), role, project, other)
        ):
            continue
        label = _attached_policy_label(project, other)
        if label is not None:
            policies.append(label)
    return tuple(sorted(set(policies)))


def _first_github_host(principal: dict[str, Any]) -> str | None:
    if principal["kind"] != "oidc":
        return None
    for host in principal.get("hosts", ()):
        if _is_github_oidc_host(host):
            return host.lower()
    return None


def _statement_github_scope(
    project: Project, resource: Resource, stmt: dict[str, Any]
) -> tuple[GitHubTrustScope | None, bool]:
    if stmt.get("Effect") != "Allow":
        return None, False
    principal = _classify_trust_principal(stmt.get("Principal"), project, resource)
    gh_host = _first_github_host(principal)
    if gh_host is None:
        return None, False
    actions = _normalize_action_list(stmt.get("Action"))
    if actions is None or not _action_matches(actions, "sts:assumerolewithwebidentity"):
        return None, False
    has_cond = _nonempty_condition(stmt)
    if has_cond is None:
        return None, True
    clauses, _ = _collect_claim_clauses(stmt.get("Condition") if has_cond else {})
    scope = _parse_github_sub_details(clauses, gh_host)
    return (None, True) if scope is None else (scope, False)


def _extract_role_github_scopes(
    project: Project, resource: Resource, statements: list[dict[str, Any]]
) -> tuple[list[GitHubTrustScope], bool]:
    scopes: list[GitHubTrustScope] = []
    unresolved = False
    for stmt in statements:
        scope, is_unresolved = _statement_github_scope(project, resource, stmt)
        unresolved = unresolved or is_unresolved
        if scope is not None:
            scopes.append(scope)
    return scopes, unresolved


def _extract_single_oidc_role(
    project: Project, resource: Resource
) -> tuple[TerraformOidcRole | None, bool]:
    statements, _err = resolve_iam_policy_document(
        project, resource, resource.attributes.get("assume_role_policy")
    )
    if statements is None:
        return None, True
    if any(stmt.get("Effect") == "Deny" for stmt in statements):
        return None, False
    scopes, unresolved = _extract_role_github_scopes(project, resource, statements)
    if not scopes:
        return None, unresolved
    raw_name = project.resolve(resource.attributes.get("name"), resource)
    raw_prefix = project.resolve(resource.attributes.get("name_prefix"), resource)
    role = TerraformOidcRole(
        resource_address=f"aws_iam_role.{resource.name}",
        role_name=raw_name if isinstance(raw_name, str) else None,
        role_name_prefix=raw_prefix if isinstance(raw_prefix, str) else None,
        file=resource.file,
        line=resource.line,
        trust=_merge_trust_scopes(scopes),
        attached_policies=_collect_role_attached_policies(project, resource),
    )
    return role, unresolved


def extract_github_oidc_roles(
    project: Project,
) -> tuple[list[TerraformOidcRole], bool]:
    roles: list[TerraformOidcRole] = []
    has_unresolved_role = False
    for resource in project.resources:
        if (
            resource.resource_type != "aws_iam_role"
            or project.instance_status(resource) != "present"
            or project.aws_provider_status(resource) is not True
        ):
            continue
        role, unresolved = _extract_single_oidc_role(project, resource)
        has_unresolved_role = has_unresolved_role or unresolved
        if role is not None:
            roles.append(role)
    return roles, has_unresolved_role
