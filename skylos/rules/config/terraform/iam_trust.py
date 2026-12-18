"""Bounded AWS IAM role trust and OIDC condition declaration analysis (SKY-D439)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from skylos.rules.config.findings import config_finding
from skylos.rules.config.terraform.iam_common import (
    _action_matches,
    _classify_trust_principal,
    _collect_claim_clauses,
    _evaluate_resource,
    _is_github_oidc_host,
    _nonempty_condition,
    _normalize_action_list,
    _result,
)
from skylos.rules.config.terraform.model import Expression, Project, Resource
from skylos.rules.config.terraform.policy_doc import resolve_iam_policy_document

TRUST_POLICY_RULE = "SKY-D439"
TRUST_RESOURCES = frozenset({"aws_iam_role"})
SUPPORTED_RULES = frozenset({TRUST_POLICY_RULE})
SUPPORTED_RESOURCES = TRUST_RESOURCES | frozenset({"aws_iam_openid_connect_provider"})

_TRUST_STMT_KEYS = frozenset(
    {"Sid", "Effect", "Principal", "NotPrincipal", "Action", "NotAction", "Condition"}
)
_GITHUB_PR_SUB_RE = re.compile(r"repo:[^/:*]+/[^/:*]+:pull_request")
_COGNITO_POOL_REF_RE = re.compile(
    r"(?:data\.)?aws_cognito_identity_pool\.[A-Za-z_][A-Za-z0-9_-]*(?:\[0\])?\.id\Z"
)
_MESSAGE = (
    "Terraform declares an AWS IAM role trust policy with a public principal "
    "or an unscoped/overbroad OIDC subject condition. Restrict Principal and "
    "OIDC subject claims to exact trusted identities."
)

ClaimClause = tuple[str, str, list[Any], bool, bool]


def _has_wildcard_char(text: str) -> bool:
    return "*" in text or "?" in text


def _classify_github_like_sub(text: str) -> str:
    if not text.startswith("repo:"):
        return "cross_repo" if _has_wildcard_char(text) else "tight"
    rest = text[len("repo:") :]
    if ":" not in rest:
        return "cross_repo"
    repo_part, scope_part = rest.split(":", 1)
    if "/" not in repo_part or _has_wildcard_char(repo_part):
        return "cross_repo"
    owner, repo = repo_part.split("/", 1)
    if not owner or not repo:
        return "cross_repo"
    if scope_part == "pull_request":
        return "single_repo_pull_request"
    return "single_repo_any_ref" if _has_wildcard_char(scope_part) else "tight"


def _github_sub_pattern_risk(
    pattern: str, *, is_like: bool, ignore_case: bool = False
) -> str:
    text = pattern.strip().lower() if ignore_case else pattern.strip()
    if is_like and _has_wildcard_char(text):
        return _classify_github_like_sub(text)
    if _GITHUB_PR_SUB_RE.fullmatch(text):
        return "single_repo_pull_request"
    return "tight" if text else "cross_repo"


def _eks_sub_pattern_risk(
    pattern: str, *, is_like: bool, ignore_case: bool = False
) -> str:
    text = pattern.strip().lower() if ignore_case else pattern.strip()
    if not is_like or not _has_wildcard_char(text):
        return "tight" if text else "cross_repo"
    if not text.startswith("system:serviceaccount:"):
        return "cross_repo"
    parts = text.split(":")
    return "cross_repo" if len(parts) < 4 or _has_wildcard_char(parts[2]) else "tight"


def _gitlab_sub_pattern_risk(
    pattern: str, *, is_like: bool, ignore_case: bool = False
) -> str:
    text = pattern.strip().lower() if ignore_case else pattern.strip()
    if not is_like or not _has_wildcard_char(text):
        return "tight" if text else "cross_repo"
    if not text.startswith("project_path:"):
        return "cross_repo"
    rest = text[len("project_path:") :]
    if ":" not in rest:
        return "cross_repo"
    proj_part = rest.split(":", 1)[0]
    return "cross_repo" if "/" not in proj_part or _has_wildcard_char(proj_part) else "tight"


def _has_concrete_repo_clause(clauses: list[ClaimClause]) -> bool | None:
    if not clauses:
        return False
    has_unknown = False
    for _, op_kind, values, _, _ in clauses:
        if any(not isinstance(v, str) for v in values):
            has_unknown = True
            continue
        is_like = op_kind == "like"
        if all((not is_like or not _has_wildcard_char(v)) and v.strip() for v in values):
            return True
    return None if has_unknown else False


def _evaluate_anded_sub_clauses(
    sub_clauses: list[ClaimClause],
    risk_fn: Any,
    host: str,
) -> dict[str, Any]:
    bad_patterns: list[str] = []
    has_unknown = False
    for _, op_kind, values, guarded, ignore_case in sub_clauses:
        if not guarded:
            continue
        if any(not isinstance(v, str) for v in values):
            has_unknown = True
            continue
        risks = [
            risk_fn(v, is_like=(op_kind == "like"), ignore_case=ignore_case)
            for v in values
        ]
        if "cross_repo" not in risks:
            return _result(
                "safe", f"OIDC trust policy scopes {host}:sub", provider_host=host
            )
        bad_patterns.extend(v for v, r in zip(values, risks) if r == "cross_repo")
    if has_unknown:
        return _result("unknown", f"OIDC {host}:sub condition contains unresolved value")
    return _result(
        "unsafe",
        f"OIDC trust policy for {host} allows cross-repository or wildcard assumption",
        finding_kind="oidc_overbroad_subject",
        provider_host=host,
        subject_patterns=bad_patterns,
    )


def _split_github_clauses(
    clauses: list[ClaimClause], host_l: str
) -> tuple[list[ClaimClause], list[ClaimClause], bool]:
    repo_keys = {
        f"{host_l}:repository",
        f"{host_l}:repository_id",
        f"{host_l}:job_workflow_ref",
    }
    sub_clauses = [c for c in clauses if c[0] == f"{host_l}:sub"]
    repo_clauses = [c for c in clauses if c[0] in repo_keys and c[3]]
    owner_only = any(c[0] == f"{host_l}:repository_owner" for c in clauses)
    return sub_clauses, repo_clauses, owner_only


def _evaluate_github_repo_only(
    has_tight_repo: bool | None, host_l: str
) -> dict[str, Any]:
    if has_tight_repo is None:
        return _result("unknown", "GitHub OIDC repository condition is unresolved")
    return _result(
        "unsafe",
        "GitHub OIDC trust policy uses overbroad wildcard repository condition",
        finding_kind="oidc_overbroad_subject",
        provider_host=host_l,
    )


def _evaluate_github_oidc_clauses(
    clauses: list[ClaimClause], host_l: str
) -> dict[str, Any]:
    sub_clauses, repo_clauses, owner_only = _split_github_clauses(clauses, host_l)
    if not sub_clauses and not repo_clauses:
        return _result(
            "unsafe",
            "GitHub OIDC trust policy does not scope subject to a specific repository",
            finding_kind=(
                "oidc_org_wide_trust" if owner_only else "oidc_missing_subject_condition"
            ),
            provider_host=host_l,
        )
    has_tight_repo = _has_concrete_repo_clause(repo_clauses)
    if has_tight_repo is True:
        return _result(
            "safe",
            "GitHub OIDC trust policy constrains repository to a concrete value",
            provider_host=host_l,
        )
    if not sub_clauses:
        return _evaluate_github_repo_only(has_tight_repo, host_l)
    if all(not c[3] for c in sub_clauses):
        return _result(
            "unsafe",
            "GitHub OIDC trust policy uses ForAllValues/IfExists on sub without Null guard",
            finding_kind="oidc_for_all_values_bypass",
            provider_host=host_l,
        )
    return _evaluate_anded_sub_clauses(sub_clauses, _github_sub_pattern_risk, host_l)


def _provider_pattern_risk(
    host_l: str, value: str, *, is_like: bool, ignore_case: bool = False
) -> str:
    if host_l.startswith("oidc.eks."):
        return _eks_sub_pattern_risk(value, is_like=is_like, ignore_case=ignore_case)
    if "gitlab" in host_l or value.strip().lower().startswith("project_path:"):
        return _gitlab_sub_pattern_risk(value, is_like=is_like, ignore_case=ignore_case)
    return "cross_repo" if (is_like and value.strip() in {"*", "**"}) else "tight"


def _is_concrete_cognito_aud(val: Any, *, is_like: bool) -> bool:
    if isinstance(val, Expression):
        return _COGNITO_POOL_REF_RE.fullmatch(val.text.strip()) is not None
    if isinstance(val, str) and val.strip():
        return not is_like or not _has_wildcard_char(val)
    return False


def _check_guarded_cognito_auds(
    aud_clauses: list[ClaimClause], host: str
) -> dict[str, Any]:
    has_unknown = False
    for _, op_kind, values, guarded, _ in aud_clauses:
        if not guarded:
            continue
        is_like = op_kind == "like"
        if all(_is_concrete_cognito_aud(v, is_like=is_like) for v in values):
            return _result(
                "safe", f"Cognito trust policy constrains {host}:aud", provider_host=host
            )
        if any(not isinstance(v, str) for v in values):
            has_unknown = True
    if has_unknown:
        return _result("unknown", f"Cognito {host}:aud condition is unresolved")
    return _result(
        "unsafe",
        f"Cognito trust policy for {host} uses overbroad wildcard audience",
        finding_kind="oidc_overbroad_subject",
        provider_host=host,
    )


def _evaluate_cognito_aud_clauses(
    clauses: list[ClaimClause], host: str
) -> dict[str, Any]:
    aud_clauses = [c for c in clauses if c[0] == "cognito-identity.amazonaws.com:aud"]
    if not aud_clauses:
        return _result(
            "unsafe",
            f"Cognito trust policy for {host} does not constrain {host}:aud",
            finding_kind="oidc_missing_subject_condition",
            provider_host=host,
        )
    if all(not c[3] for c in aud_clauses):
        return _result(
            "unsafe",
            f"Cognito trust policy uses ForAllValues/IfExists on {host}:aud without Null guard",
            finding_kind="oidc_for_all_values_bypass",
            provider_host=host,
        )
    return _check_guarded_cognito_auds(aud_clauses, host)


def _evaluate_oidc_host_condition(
    host: str, condition: dict[str, Any]
) -> dict[str, Any]:
    clauses, _ = _collect_claim_clauses(condition)
    host_l = host.lower()
    if _is_github_oidc_host(host_l):
        return _evaluate_github_oidc_clauses(clauses, host_l)
    if host_l == "cognito-identity.amazonaws.com":
        return _evaluate_cognito_aud_clauses(clauses, host)
    sub_clauses = [c for c in clauses if c[0] == f"{host_l}:sub"]
    if not sub_clauses:
        return _result(
            "unsafe",
            f"OIDC trust policy for {host} does not constrain {host}:sub",
            finding_kind="oidc_missing_subject_condition",
            provider_host=host,
        )
    if all(not c[3] for c in sub_clauses):
        return _result(
            "unsafe",
            f"OIDC trust policy uses ForAllValues/IfExists on {host}:sub without Null guard",
            finding_kind="oidc_for_all_values_bypass",
            provider_host=host,
        )
    return _evaluate_anded_sub_clauses(
        sub_clauses,
        lambda v, *, is_like, ignore_case=False: _provider_pattern_risk(
            host_l, v, is_like=is_like, ignore_case=ignore_case
        ),
        host,
    )


def _evaluate_oidc_statement(
    statement: dict[str, Any], hosts: list[str], has_cond: bool
) -> dict[str, Any]:
    actions = _normalize_action_list(statement.get("Action"))
    if actions is None:
        return _result("unknown", "Unresolved trust policy Action")
    if not _action_matches(actions, "sts:assumerolewithwebidentity"):
        return _result("safe", "Federated trust does not allow web identity assume")
    cond = statement.get("Condition") if has_cond else {}
    host_results = [_evaluate_oidc_host_condition(host, cond) for host in hosts]
    for status in ("unsafe", "unknown", "safe"):
        hits = [r for r in host_results if r["status"] == status]
        if hits:
            return hits[0]
    return _result("unknown", "No OIDC provider hosts evaluated")


def _evaluate_trust_principal_kind(
    statement: dict[str, Any], principal_info: dict[str, Any], has_cond: bool
) -> dict[str, Any]:
    kind = principal_info["kind"]
    if kind == "public":
        return (
            _result("unknown", "Wildcard trust Principal is gated by Condition")
            if has_cond
            else _result(
                "unsafe",
                "IAM role trust policy allows unconditional wildcard Principal",
                finding_kind="public_trust_principal",
            )
        )
    if kind == "oidc":
        return _evaluate_oidc_statement(statement, principal_info["hosts"], has_cond)
    if kind == "unknown":
        return _result("unknown", "Trust policy Principal is unresolved or unsupported")
    return _result("safe", "IAM role trust policy scopes Principal to trusted identities")


def _evaluate_trust_statement(
    statement: dict[str, Any], project: Project, resource: Resource
) -> dict[str, Any]:
    if set(statement) - _TRUST_STMT_KEYS:
        return _result("unknown", "Unsupported trust policy statement keys")
    effect = statement.get("Effect")
    if effect == "Deny":
        return _result("deny", "Explicit Deny in trust policy")
    if effect != "Allow":
        return _result("unknown", "Invalid or unresolved trust statement Effect")
    has_cond = _nonempty_condition(statement)
    if has_cond is None:
        return _result("unknown", "Malformed Condition block in trust policy")
    if "NotPrincipal" in statement:
        return (
            _result("unknown", "Conditioned NotPrincipal requires review")
            if has_cond
            else _result(
                "unsafe",
                "Trust policy Allow statement uses unconditional NotPrincipal",
                finding_kind="unconditional_not_principal",
            )
        )
    principal_info = _classify_trust_principal(
        statement.get("Principal"), project, resource
    )
    return _evaluate_trust_principal_kind(statement, principal_info, has_cond)


def _summarize_trust_outcomes(outcomes: list[dict[str, Any]]) -> dict[str, Any]:
    statuses = {item["status"] for item in outcomes}
    if "unsafe" in statuses:
        if "deny" in statuses:
            return _result(
                "unknown",
                "Trust policy contains both broad Allow and explicit Deny statements",
            )
        return next(item for item in outcomes if item["status"] == "unsafe")
    if "unknown" in statuses:
        return _result("unknown", "One or more trust statements could not be evaluated")
    return _result("safe", "IAM role trust policy is properly scoped")


def _evaluate_trust_policy(project: Project, resource: Resource) -> dict[str, Any]:
    statements, err = resolve_iam_policy_document(
        project, resource, resource.attributes.get("assume_role_policy")
    )
    if statements is None:
        return _result("unknown", err or "assume_role_policy is unresolved")
    outcomes = [_evaluate_trust_statement(stmt, project, resource) for stmt in statements]
    return _summarize_trust_outcomes(outcomes)


def evaluate_project(
    project: Project, *, ignore: set[str] | None = None
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if TRUST_POLICY_RULE in set(ignore or ()):
        return [], []
    checks: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for resource in project.resources:
        if resource.resource_type not in TRUST_RESOURCES:
            continue
        result = _evaluate_resource(project, resource, _evaluate_trust_policy)
        check = {
            "rule_id": TRUST_POLICY_RULE,
            "resource": f"{resource.resource_type}.{resource.name}",
            "resource_type": resource.resource_type,
            "file": resource.file,
            "line": resource.line,
            **result,
        }
        checks.append(check)
        if result["status"] == "unsafe":
            finding = config_finding(
                rule_id=TRUST_POLICY_RULE,
                domain="cloud",
                provider="aws",
                name=check["resource"],
                message=_MESSAGE,
                file=Path(resource.file),
                line=resource.line,
                severity="HIGH",
                value=check["resource"],
                finding_type="terraform",
            )
            finding["resource"] = check["resource"]
            finding["metadata"] = {
                "terraform": {**check, "scope": "declaration_policy"}
            }
            findings.append(finding)
    return checks, findings
