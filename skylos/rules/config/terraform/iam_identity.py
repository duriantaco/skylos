"""Bounded AWS IAM identity-policy declaration analysis (SKY-D438)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from skylos.rules.config.findings import config_finding
from skylos.rules.config.terraform.iam_common import (
    _action_matches,
    _evaluate_resource,
    _has_guarded_concrete_claim,
    _nonempty_condition,
    _normalize_action_list,
    _result,
)
from skylos.rules.config.terraform.model import Expression, Project, Resource, Unknown
from skylos.rules.config.terraform.policy_doc import (
    MAX_POLICY_VALUES,
    resolve_iam_policy_document,
)

WILDCARD_POLICY_RULE = "SKY-D438"
POLICY_RESOURCES = frozenset(
    {
        "aws_iam_policy",
        "aws_iam_role_policy",
        "aws_iam_user_policy",
        "aws_iam_group_policy",
        "aws_iam_role",
    }
)
SUPPORTED_RULES = frozenset({WILDCARD_POLICY_RULE})
SUPPORTED_RESOURCES = POLICY_RESOURCES

_IDENTITY_STMT_KEYS = frozenset(
    {"Sid", "Effect", "Action", "NotAction", "Resource", "NotResource", "Condition"}
)
_IAM_ESCALATION_ACTIONS = frozenset(
    {
        "iam:addusertogroup",
        "iam:attachgrouppolicy",
        "iam:attachrolepolicy",
        "iam:attachuserpolicy",
        "iam:createaccesskey",
        "iam:createloginprofile",
        "iam:createpolicyversion",
        "iam:putgrouppolicy",
        "iam:putrolepolicy",
        "iam:putuserpolicy",
        "iam:setdefaultpolicyversion",
        "iam:updateassumerolepolicy",
        "iam:updateloginprofile",
    }
)
_PASSROLE_TARGET_ACTIONS = frozenset(
    {
        "cloudformation:createstack",
        "codebuild:createproject",
        "datapipeline:createpipeline",
        "ec2:runinstances",
        "ecs:registertaskdefinition",
        "ecs:runtask",
        "glue:createdevendpoint",
        "glue:createjob",
        "lambda:createfunction",
        "sagemaker:createnotebookinstance",
    }
)
_PASSROLE_ONLY_ACTIONS = frozenset({"iam:passrole"})
_PASSROLE_BOUNDING_KEYS = frozenset(
    {"iam:passedtoservice", "iam:associatedresourcearn"}
)
_ROLE_ATTR_REF_RE = re.compile(
    r"aws_iam_role\.([A-Za-z_][A-Za-z0-9_-]*)(?:\[0\])?\.(?:id|name|arn)\Z"
)
_POLICY_ARN_REF_RE = re.compile(
    r"aws_iam_policy\.([A-Za-z_][A-Za-z0-9_-]*)(?:\[0\])?\.arn\Z"
)
_WILDCARD_IAM_ARN_RE = re.compile(
    r"arn:aws(?:-[a-z-]+)?:iam::(?:\$\{[^}]+\}|\*|[0-9]{12}):(?:\*+|(?:role|user|group|policy)/\*+)\Z"
)
_MESSAGE = (
    "Terraform declares an AWS IAM policy with unconstrained wildcard or "
    "privilege-escalation permissions. Scope actions, resources, and "
    "conditions to least privilege."
)


def _classify_conditioned_allow(
    actions: list[str], condition: dict[str, Any]
) -> tuple[str, dict[str, Any]]:
    if set(actions) <= _PASSROLE_ONLY_ACTIONS and _has_guarded_concrete_claim(
        condition, _PASSROLE_BOUNDING_KEYS
    ):
        return "safe", {}
    return "unknown", {"reason": "Conditioned IAM Allow statement requires review"}


def _is_wildcard_iam_resource(value: Any) -> bool:
    raw = (
        value
        if isinstance(value, str)
        else value.raw
        if isinstance(value, Unknown) and isinstance(value.raw, str)
        else None
    )
    if raw is None:
        return False
    lowered = raw.strip().lower()
    return lowered == "*" or _WILDCARD_IAM_ARN_RE.fullmatch(lowered) is not None


def _as_resource_list(resources: Any) -> list[Any] | None:
    items = (
        [resources]
        if isinstance(resources, (str, Expression, Unknown))
        else resources
    )
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_POLICY_VALUES:
        return None
    return items


def _has_wildcard_all_resource(resources: Any) -> bool | None:
    items = _as_resource_list(resources)
    if items is None:
        return None
    if any(isinstance(item, str) and item.strip() == "*" for item in items):
        return True
    return None if any(not isinstance(item, str) for item in items) else False


def _has_wildcard_iam_resource(resources: Any) -> bool | None:
    items = _as_resource_list(resources)
    if items is None:
        return None
    if any(_is_wildcard_iam_resource(item) for item in items):
        return True
    return None if any(not isinstance(item, str) for item in items) else False


def _classify_not_action_statement(
    statement: dict[str, Any], has_cond: bool
) -> tuple[str, dict[str, Any]]:
    if _normalize_action_list(statement["NotAction"]) is None:
        return "unknown", {"reason": "Unresolved NotAction"}
    if has_cond:
        return "unknown", {"reason": "Conditioned NotAction requires review"}
    wild_res = (
        True
        if "NotResource" in statement
        else _has_wildcard_all_resource(statement.get("Resource"))
    )
    if wild_res is True:
        return "unsafe", {"finding_kind": "allow_not_action_wildcard"}
    return ("safe" if wild_res is False else "unknown"), {}


def _classify_not_resource_statement(
    actions: list[str], has_cond: bool
) -> tuple[str, dict[str, Any]]:
    if has_cond:
        return "unknown", {"reason": "Conditioned NotResource requires review"}
    if any(action in {"*", "*:*"} for action in actions) or any(
        _action_matches(actions, act) for act in _IAM_ESCALATION_ACTIONS
    ):
        return "unsafe", {"finding_kind": "allow_not_resource_escalation"}
    return "unknown", {"reason": "NotResource grant requires review"}


def _check_unconditioned_allow(
    actions: list[str], raw_resource: Any
) -> tuple[str, dict[str, Any]]:
    wild_all = _has_wildcard_all_resource(raw_resource)
    wild_iam = _has_wildcard_iam_resource(raw_resource)
    if any(action in {"*", "*:*"} for action in actions) and wild_all is True:
        return "unsafe", {"finding_kind": "wildcard_admin", "actions": actions}
    matched_esc = sorted(
        act for act in _IAM_ESCALATION_ACTIONS if _action_matches(actions, act)
    )
    if matched_esc and wild_iam is True:
        return "unsafe", {
            "finding_kind": "iam_privilege_escalation",
            "matched_actions": matched_esc,
        }
    if _action_matches(actions, "sts:assumerole") and wild_iam is True:
        return "unsafe", {"finding_kind": "wildcard_sts_assume_role", "actions": actions}
    return _check_passrole_allow(actions, wild_all, wild_iam)


def _check_passrole_allow(
    actions: list[str], wild_all: bool | None, wild_iam: bool | None
) -> tuple[str, dict[str, Any]]:
    has_passrole = _action_matches(actions, "iam:passrole") and wild_iam is True
    pass_targets = sorted(
        act for act in _PASSROLE_TARGET_ACTIONS if _action_matches(actions, act)
    )
    if has_passrole and pass_targets:
        return "unsafe", {
            "finding_kind": "iam_passrole_escalation",
            "pass_targets": pass_targets,
        }
    if wild_all is None or wild_iam is None:
        return "unknown", {"reason": "Unresolved Resource in IAM statement"}
    return "safe", {"has_unscoped_passrole": has_passrole, "pass_targets": pass_targets}


def _classify_identity_statement(
    statement: dict[str, Any],
) -> tuple[str, dict[str, Any]]:
    if set(statement) - _IDENTITY_STMT_KEYS:
        return "unknown", {"reason": "Unsupported IAM policy statement keys"}
    effect = statement.get("Effect")
    if effect == "Deny":
        return "deny", {}
    if effect != "Allow":
        return "unknown", {"reason": "Invalid or unresolved IAM statement Effect"}
    has_cond = _nonempty_condition(statement)
    if has_cond is None:
        return "unknown", {"reason": "Malformed Condition block"}
    if "NotAction" in statement:
        return _classify_not_action_statement(statement, has_cond)
    actions = _normalize_action_list(statement.get("Action"))
    if actions is None:
        return "unknown", {"reason": "Unresolved or missing IAM Action"}
    if "NotResource" in statement:
        return _classify_not_resource_statement(actions, has_cond)
    if has_cond:
        return _classify_conditioned_allow(actions, statement["Condition"])
    return _check_unconditioned_allow(actions, statement.get("Resource"))


def _evaluate_identity_statements(statements: list[dict[str, Any]]) -> dict[str, Any]:
    outcomes = [_classify_identity_statement(stmt) for stmt in statements]
    has_deny = any(status == "deny" for status, _ in outcomes)
    unsafe_items = [
        (idx, info) for idx, (status, info) in enumerate(outcomes) if status == "unsafe"
    ]
    if unsafe_items:
        if has_deny:
            return _result(
                "unknown",
                "Policy contains both broad Allow and explicit Deny statements",
            )
        return _result(
            "unsafe",
            "Unconstrained wildcard or privilege-escalation IAM grant",
            statement_indexes=[idx for idx, _ in unsafe_items],
            details=[info for _, info in unsafe_items],
        )
    return _evaluate_passrole_and_remaining(outcomes, has_deny)


def _evaluate_passrole_and_remaining(
    outcomes: list[tuple[str, dict[str, Any]]], has_deny: bool
) -> dict[str, Any]:
    has_passrole = any(info.get("has_unscoped_passrole") for _, info in outcomes)
    pass_targets = sorted(
        {target for _, info in outcomes for target in info.get("pass_targets", ())}
    )
    if has_passrole and pass_targets:
        if has_deny:
            return _result(
                "unknown",
                "Policy combines iam:PassRole and pass targets alongside explicit Deny",
            )
        return _result(
            "unsafe",
            "Unscoped iam:PassRole combined with service-creation permissions",
            finding_kind="iam_passrole_escalation",
            pass_targets=pass_targets,
        )
    if any(status == "unknown" for status, _ in outcomes):
        return _result(
            "unknown", "One or more IAM policy statements could not be fully evaluated"
        )
    return _result("safe", "IAM policy grants bounded permissions without escalation")


def _statement_passrole_signals(
    statements: list[dict[str, Any]],
) -> tuple[bool, set[str], bool]:
    has_passrole = False
    pass_targets: set[str] = set()
    has_deny = False
    for stmt in statements:
        status, info = _classify_identity_statement(stmt)
        if status == "deny":
            has_deny = True
        elif status == "safe":
            has_passrole = has_passrole or bool(info.get("has_unscoped_passrole"))
            pass_targets.update(info.get("pass_targets", ()))
    return has_passrole, pass_targets, has_deny


def _other_targets_role(
    raw_ref: Any, role: Resource, role_name: Any, project: Project, other: Resource
) -> bool:
    if isinstance(raw_ref, Expression):
        match = _ROLE_ATTR_REF_RE.fullmatch(raw_ref.text.strip())
        if match is not None and match.group(1) == role.name:
            return True
    resolved = project.resolve(raw_ref, other)
    return (
        isinstance(resolved, str)
        and isinstance(role_name, str)
        and resolved == role_name
    )


def _inline_policy_docs(project: Project, role: Resource) -> list[list[dict[str, Any]]]:
    raw_inline = role.attributes.get("inline_policy")
    blocks = (
        [raw_inline]
        if role.file.endswith(".tf.json") and isinstance(raw_inline, dict)
        else raw_inline
        if isinstance(raw_inline, list)
        else []
    )
    docs: list[list[dict[str, Any]]] = []
    for block in blocks:
        if isinstance(block, dict):
            stmts, _ = resolve_iam_policy_document(project, role, block.get("policy"))
            if stmts is not None:
                docs.append(stmts)
    return docs


def _resolve_attached_policy_doc(
    project: Project, other: Resource, policy_by_name: dict[str, Resource]
) -> list[dict[str, Any]] | None:
    if other.resource_type == "aws_iam_role_policy":
        stmts, _ = resolve_iam_policy_document(
            project, other, other.attributes.get("policy")
        )
        return stmts
    if other.resource_type != "aws_iam_role_policy_attachment":
        return None
    raw_arn = other.attributes.get("policy_arn")
    if not isinstance(raw_arn, Expression):
        return None
    match = _POLICY_ARN_REF_RE.fullmatch(raw_arn.text.strip())
    if match is None or match.group(1) not in policy_by_name:
        return None
    target = policy_by_name[match.group(1)]
    stmts, _ = resolve_iam_policy_document(project, target, target.attributes.get("policy"))
    return stmts


def _is_active_module_resource(
    project: Project, candidate: Resource, module: Any
) -> bool:
    return (
        candidate.module == module
        and project.instance_status(candidate) == "present"
        and project.aws_provider_status(candidate) is True
    )


def _managed_policy_docs(
    project: Project, role: Resource, policy_by_name: dict[str, Resource]
) -> list[list[dict[str, Any]]]:
    raw_managed = project.lookup_local_raw(
        role.attributes.get("managed_policy_arns"), role
    )
    if not isinstance(raw_managed, list):
        return []
    docs: list[list[dict[str, Any]]] = []
    for item in raw_managed:
        if not isinstance(item, Expression):
            continue
        match = _POLICY_ARN_REF_RE.fullmatch(item.text.strip())
        if match is None or match.group(1) not in policy_by_name:
            continue
        target = policy_by_name[match.group(1)]
        stmts, _ = resolve_iam_policy_document(
            project, target, target.attributes.get("policy")
        )
        if stmts is not None:
            docs.append(stmts)
    return docs


def _role_attached_policy_docs(
    project: Project, role: Resource
) -> list[list[dict[str, Any]]]:
    docs = _inline_policy_docs(project, role)
    policy_by_name = {
        res.name: res
        for res in project.resources
        if res.resource_type == "aws_iam_policy"
        and _is_active_module_resource(project, res, role.module)
    }
    docs.extend(_managed_policy_docs(project, role, policy_by_name))
    role_name = project.resolve(role.attributes.get("name"), role)
    for other in project.resources:
        if not _is_active_module_resource(project, other, role.module):
            continue
        if not _other_targets_role(
            other.attributes.get("role"), role, role_name, project, other
        ):
            continue
        stmts = _resolve_attached_policy_doc(project, other, policy_by_name)
        if stmts is not None:
            docs.append(stmts)
    return docs


def _evaluate_role_combined_passrole(
    project: Project, resource: Resource
) -> dict[str, Any] | None:
    docs = _role_attached_policy_docs(project, resource)
    if len(docs) < 2:
        return None
    has_passrole = False
    pass_targets: set[str] = set()
    has_deny = False
    for stmts in docs:
        pr, targets, deny = _statement_passrole_signals(stmts)
        has_passrole = has_passrole or pr
        pass_targets.update(targets)
        has_deny = has_deny or deny
    if not (has_passrole and pass_targets):
        return None
    if has_deny:
        return _result(
            "unknown",
            "Role combines split iam:PassRole and service-creation policies alongside explicit Deny",
        )
    return _result(
        "unsafe",
        "Role combines unscoped iam:PassRole and service-creation permissions across attached policies",
        finding_kind="iam_split_policy_passrole_escalation",
        pass_targets=sorted(pass_targets),
    )


def _evaluate_inline_blocks(
    project: Project, resource: Resource, raw_inline: Any
) -> list[dict[str, Any]]:
    blocks = (
        [raw_inline]
        if resource.file.endswith(".tf.json") and isinstance(raw_inline, dict)
        else raw_inline
    )
    if not isinstance(blocks, list) or any(not isinstance(b, dict) for b in blocks):
        return [_result("unknown", "Unresolved inline_policy declaration")]
    results = []
    for block in blocks:
        statements, err = resolve_iam_policy_document(
            project, resource, block.get("policy")
        )
        results.append(
            _result("unknown", err or "Unresolved inline_policy")
            if statements is None
            else _evaluate_identity_statements(statements)
        )
    return results


def _has_dynamic_inline_policy(project: Project, resource: Resource) -> bool:
    if "dynamic" not in resource.attributes:
        return False
    dynamic = project.lookup_local_raw(resource.attributes["dynamic"], resource)
    return not isinstance(dynamic, list) or any(
        not isinstance(item, dict) or "inline_policy" in item for item in dynamic
    )


def _evaluate_role_inline_policies(
    project: Project, resource: Resource
) -> dict[str, Any]:
    if _has_dynamic_inline_policy(project, resource):
        return _result("unknown", "Dynamic inline_policy blocks require expansion")
    results = (
        _evaluate_inline_blocks(project, resource, resource.attributes["inline_policy"])
        if "inline_policy" in resource.attributes
        else []
    )
    combined = _evaluate_role_combined_passrole(project, resource)
    if combined is not None:
        results.append(combined)
    for status in ("unsafe", "unknown", "safe"):
        matching = [item for item in results if item["status"] == status]
        if matching:
            return _result(status, matching[0]["reason"], inline_checks=results)
    return _result("not_applicable", "No inline_policy declared on aws_iam_role")


def _evaluate_identity_policy(project: Project, resource: Resource) -> dict[str, Any]:
    if resource.resource_type == "aws_iam_role":
        return _evaluate_role_inline_policies(project, resource)
    statements, err = resolve_iam_policy_document(
        project, resource, resource.attributes.get("policy")
    )
    if statements is None:
        return _result("unknown", err or "IAM policy is unresolved")
    return _evaluate_identity_statements(statements)


def evaluate_project(
    project: Project, *, ignore: set[str] | None = None
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if WILDCARD_POLICY_RULE in set(ignore or ()):
        return [], []
    checks: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for resource in project.resources:
        if resource.resource_type not in POLICY_RESOURCES:
            continue
        result = _evaluate_resource(project, resource, _evaluate_identity_policy)
        check = {
            "rule_id": WILDCARD_POLICY_RULE,
            "resource": f"{resource.resource_type}.{resource.name}",
            "resource_type": resource.resource_type,
            "file": resource.file,
            "line": resource.line,
            **result,
        }
        checks.append(check)
        if result["status"] == "unsafe":
            finding = config_finding(
                rule_id=WILDCARD_POLICY_RULE,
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
