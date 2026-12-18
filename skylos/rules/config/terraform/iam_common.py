"""Shared IAM policy, principal, and condition primitives for Terraform AWS rules."""

from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from typing import Any

from skylos.rules.config.terraform.model import Expression, Project, Resource, Unknown
from skylos.rules.config.terraform.policy_doc import MAX_POLICY_VALUES

_IAM_ACTION_RE = re.compile(r"(?:\*|[a-z0-9*-]+:[a-z0-9*?_-]+)\Z")
_OIDC_PROVIDER_REF_RE = re.compile(
    r"(data\.)?aws_iam_openid_connect_provider\.([A-Za-z_][A-Za-z0-9_-]*)(?:\[0\])?\.arn\Z"
)
_GITHUB_GHE_HOST_RE = re.compile(
    r"token\.actions\.[a-z0-9-]+\.ghe\.com(?:/[a-z0-9._-]+)?\Z"
)
_OIDC_ARN_RE = re.compile(
    r"arn:aws(?:-[a-z-]+)?:iam::(?:\$\{[^}]+\}|[0-9]{12}):oidc-provider/([A-Za-z0-9._:/-]+)\Z"
)
_AWS_ACCOUNT_OR_PRINCIPAL_RE = re.compile(
    r"(?:[0-9]{12}|arn:(?:aws|aws-cn|aws-us-gov):iam::[0-9]{12}:(?:root|(?:user|role|assumed-role)/[A-Za-z0-9+=,.@_/-]+))\Z"
)
_SERVICE_PRINCIPAL_RE = re.compile(r"[a-z0-9][a-z0-9.-]*\.amazonaws\.com(?:\.cn)?\Z")
_SAML_ARN_RE = re.compile(
    r"arn:aws(?:-[a-z-]+)?:iam::(?:\$\{[^}]+\}|[0-9]{12}):saml-provider/[A-Za-z0-9+=,.@_/-]+\Z"
)
_CANONICAL_USER_RE = re.compile(r"[0-9a-fA-F]{64}\Z")
_KNOWN_WEB_IDENTITY_HOSTS = frozenset(
    {
        "accounts.google.com",
        "cognito-identity.amazonaws.com",
        "graph.facebook.com",
        "www.amazon.com",
    }
)
_PRINCIPAL_REGEX_BY_KEY = {
    "AWS": _AWS_ACCOUNT_OR_PRINCIPAL_RE,
    "Service": _SERVICE_PRINCIPAL_RE,
    "CanonicalUser": _CANONICAL_USER_RE,
}
_STRING_EXACT_OPS = frozenset(
    {
        "stringequals",
        "stringequalsignorecase",
        "foranyvalue:stringequals",
        "foranyvalue:stringequalsignorecase",
    }
)
_STRING_LIKE_OPS = frozenset(
    {
        "stringlike",
        "stringlikeignorecase",
        "foranyvalue:stringlike",
        "foranyvalue:stringlikeignorecase",
    }
)
_FOR_ALL_EXACT_OPS = frozenset(
    {
        "forallvalues:stringequals",
        "forallvalues:stringequalsignorecase",
        "stringequalsifexists",
        "stringequalsignorecaseifexists",
    }
)
_FOR_ALL_LIKE_OPS = frozenset(
    {
        "forallvalues:stringlike",
        "forallvalues:stringlikeignorecase",
        "stringlikeifexists",
        "stringlikeignorecaseifexists",
    }
)
_CONDITION_OP_TABLE: dict[str, tuple[str, bool, bool]] = {
    **{op: ("exact", False, op.endswith("ignorecase")) for op in _STRING_EXACT_OPS},
    **{op: ("like", False, op.endswith("ignorecase")) for op in _STRING_LIKE_OPS},
    **{op: ("exact", True, "ignorecase" in op) for op in _FOR_ALL_EXACT_OPS},
    **{op: ("like", True, "ignorecase" in op) for op in _FOR_ALL_LIKE_OPS},
}


def _result(status: str, reason: str, **evidence: Any) -> dict[str, Any]:
    return {"status": status, "reason": reason, "evidence": evidence}


def _evaluate_resource(
    project: Project, resource: Resource, evaluator: Any
) -> dict[str, Any]:
    instance = project.instance_status(resource)
    if instance == "absent":
        return _result(
            "not_applicable", "No declared instances (zero count/empty for_each)"
        )
    if instance == "unknown":
        return _result("unknown", "Resource instance expansion is unresolved")
    if project.aws_provider_status(resource) is not True:
        return _result(
            "unknown", "Official AWS provider identity is unresolved or absent"
        )
    return evaluator(project, resource)


def _is_valid_action_item(item: Any) -> bool:
    return (
        isinstance(item, str)
        and 0 < len(item) <= 2048
        and _IAM_ACTION_RE.fullmatch(item.strip().lower()) is not None
    )


def _normalize_action_list(value: Any) -> list[str] | None:
    items = [value] if isinstance(value, str) else value
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_POLICY_VALUES:
        return None
    if not all(_is_valid_action_item(item) for item in items):
        return None
    return [item.strip().lower() for item in items]


def _action_matches(declared_actions: list[str], target: str) -> bool:
    return any(fnmatch.fnmatchcase(target, pattern) for pattern in declared_actions)


def _nonempty_condition(statement: dict[str, Any]) -> bool | None:
    if "Condition" not in statement:
        return False
    cond = statement["Condition"]
    if not isinstance(cond, dict):
        return None
    if any(not isinstance(mapping, dict) for mapping in cond.values()):
        return None
    return any(bool(mapping) for mapping in cond.values())


def _is_github_oidc_host(host: str) -> bool:
    host_l = host.strip().lower().rstrip("/")
    return (
        host_l == "token.actions.githubusercontent.com"
        or host_l.startswith("token.actions.githubusercontent.com/")
        or _GITHUB_GHE_HOST_RE.fullmatch(host_l) is not None
    )


def _extract_host_from_provider_block(
    project: Project, other: Any
) -> str | None:
    if (
        project.instance_status(other) == "absent"
        or project.aws_provider_status(other) is not True
    ):
        return None
    url = project.resolve(other.attributes.get("url"), other)
    if isinstance(url, str):
        cleaned = url.strip().removeprefix("https://").removeprefix("http://")
        return cleaned.rstrip("/") or None
    arn = project.resolve(other.attributes.get("arn"), other)
    if isinstance(arn, str):
        arn_match = _OIDC_ARN_RE.fullmatch(arn.strip())
        if arn_match is not None:
            return arn_match.group(1).rstrip("/")
    return None


def _lookup_oidc_provider_url_host(
    project: Project,
    module: Path,
    provider_name: str,
    *,
    is_data: bool = False,
) -> str | None:
    pool = project.data_sources if is_data else project.resources
    for other in pool:
        if (
            other.module != module
            or other.resource_type != "aws_iam_openid_connect_provider"
            or other.name != provider_name
        ):
            continue
        return _extract_host_from_provider_block(project, other)
    return None


def _extract_oidc_provider_host(
    value: Any, project: Project, resource: Resource
) -> tuple[str | None, bool]:
    if isinstance(value, Expression):
        match = _OIDC_PROVIDER_REF_RE.fullmatch(value.text.strip())
        if match is None:
            return None, False
        host = _lookup_oidc_provider_url_host(
            project,
            resource.module,
            match.group(2),
            is_data=bool(match.group(1)),
        )
        return host, False
    raw_text = (
        value
        if isinstance(value, str)
        else value.raw
        if isinstance(value, Unknown) and isinstance(value.raw, str)
        else None
    )
    if raw_text is None:
        return None, False
    stripped = raw_text.strip()
    if stripped in _KNOWN_WEB_IDENTITY_HOSTS:
        return stripped, False
    if _SAML_ARN_RE.fullmatch(stripped):
        return None, True
    arn_match = _OIDC_ARN_RE.fullmatch(stripped)
    return (arn_match.group(1).rstrip("/"), False) if arn_match else (None, False)


def _classify_principal_item(
    key: str, item: Any, project: Project, resource: Resource
) -> tuple[str, str | None]:
    if key in {"AWS", "*", "Federated"} and item == "*":
        return "public", None
    pattern = _PRINCIPAL_REGEX_BY_KEY.get(key)
    if pattern is not None:
        ok = isinstance(item, str) and bool(pattern.fullmatch(item))
        return ("scoped" if ok else "unknown"), None
    if key == "Federated":
        host, is_saml = _extract_oidc_provider_host(item, project, resource)
        if host is not None:
            return "oidc", host
        return ("scoped" if is_saml else "unknown"), None
    return "unknown", None


def _summarize_principal_items(
    classified: list[tuple[str, str | None]],
) -> tuple[str, list[str]]:
    hosts: list[str] = []
    has_unknown = False
    for kind, host in classified:
        if kind == "public":
            return "public", []
        if kind == "oidc" and host is not None:
            hosts.append(host)
        elif kind == "unknown":
            has_unknown = True
    if hosts:
        return ("oidc_unknown" if has_unknown else "oidc"), hosts
    return ("unknown" if has_unknown else "scoped"), []


def _classify_principal_entries(
    key: str,
    raw_val: Any,
    project: Project,
    resource: Resource,
) -> tuple[str, list[str]]:
    items = raw_val if isinstance(raw_val, list) else [raw_val]
    if not 1 <= len(items) <= MAX_POLICY_VALUES:
        return "unknown", []
    classified = [
        _classify_principal_item(key, item, project, resource) for item in items
    ]
    return _summarize_principal_items(classified)


def _classify_principal_mapping(
    principal: dict[str, Any], project: Project, resource: Resource
) -> dict[str, Any]:
    oidc_hosts: list[str] = []
    has_unknown = False
    for key, raw_val in principal.items():
        status, hosts = _classify_principal_entries(key, raw_val, project, resource)
        if status == "public":
            return {"kind": "public"}
        oidc_hosts.extend(hosts)
        if status in {"unknown", "oidc_unknown"}:
            has_unknown = True
    if oidc_hosts:
        return {"kind": "oidc", "hosts": oidc_hosts, "has_unknown": has_unknown}
    return {"kind": "unknown" if has_unknown else "scoped"}


def _classify_trust_principal(
    principal: Any, project: Project, resource: Resource
) -> dict[str, Any]:
    if principal == "*":
        return {"kind": "public"}
    if isinstance(principal, str):
        ok = bool(_AWS_ACCOUNT_OR_PRINCIPAL_RE.fullmatch(principal))
        return {"kind": "scoped" if ok else "unknown"}
    if not isinstance(principal, dict) or not principal:
        return {"kind": "unknown"}
    if set(principal) - {"AWS", "Service", "Federated", "CanonicalUser", "*"}:
        return {"kind": "unknown"}
    return _classify_principal_mapping(principal, project, resource)


def _is_false_value(val: Any) -> bool:
    return val is False or (isinstance(val, str) and val.lower() == "false")


def _null_guarded_keys(condition: dict[str, Any]) -> set[str]:
    guarded: set[str] = set()
    for op, mapping in condition.items():
        if not isinstance(op, str) or op.lower() != "null" or not isinstance(mapping, dict):
            continue
        for key, raw_val in mapping.items():
            vals = raw_val if isinstance(raw_val, list) else [raw_val]
            if isinstance(key, str) and any(_is_false_value(v) for v in vals):
                guarded.add(key.lower())
    return guarded


def _clauses_for_operator(
    mapping: dict[Any, Any],
    op_info: tuple[str, bool, bool],
    guarded_null: set[str],
) -> tuple[list[tuple[str, str, list[Any], bool, bool]], bool]:
    op_kind, is_for_all, ignore_case = op_info
    out: list[tuple[str, str, list[Any], bool, bool]] = []
    unbounded = False
    for key, raw_vals in mapping.items():
        if not isinstance(key, str):
            continue
        vals = raw_vals if isinstance(raw_vals, list) else [raw_vals]
        key_lower = key.lower()
        guarded = not is_for_all or key_lower in guarded_null
        unbounded = unbounded or (not guarded)
        out.append((key_lower, op_kind, vals, guarded, ignore_case))
    return out, unbounded


def _collect_claim_clauses(
    condition: dict[str, Any],
) -> tuple[list[tuple[str, str, list[Any], bool, bool]], bool]:
    guarded_null = _null_guarded_keys(condition)
    clauses: list[tuple[str, str, list[Any], bool, bool]] = []
    unbounded_for_all = False
    for raw_op, mapping in condition.items():
        op_info = _CONDITION_OP_TABLE.get(raw_op.lower()) if isinstance(raw_op, str) else None
        if op_info is None or not isinstance(mapping, dict):
            continue
        op_clauses, op_unbounded = _clauses_for_operator(mapping, op_info, guarded_null)
        clauses.extend(op_clauses)
        unbounded_for_all = unbounded_for_all or op_unbounded
    return clauses, unbounded_for_all


def _is_concrete_claim_value(val: Any, *, is_like: bool) -> bool:
    if not isinstance(val, str) or not val.strip():
        return False
    return not is_like or ("*" not in val and "?" not in val)


def _has_guarded_concrete_claim(
    condition: dict[str, Any], target_keys: frozenset[str]
) -> bool:
    clauses, _ = _collect_claim_clauses(condition)
    for key, op_kind, values, guarded, _ignore_case in clauses:
        if not guarded or key not in target_keys:
            continue
        if all(_is_concrete_claim_value(v, is_like=(op_kind == "like")) for v in values):
            return True
    return False

