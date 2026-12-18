"""Bounded AWS public serverless/resource policy and EKS endpoint policies."""

from __future__ import annotations

from ipaddress import ip_network
import re
from pathlib import Path
from typing import Any

from skylos.rules.config.findings import config_finding
from skylos.rules.config.terraform import aws
from skylos.rules.config.terraform.iam_common import (
    _classify_trust_principal,
    _evaluate_resource,
    _nonempty_condition,
    _result,
)
from skylos.rules.config.terraform.model import Project, Resource, is_unknown
from skylos.rules.config.terraform.policy_doc import resolve_iam_policy_document

PUBLIC_RESOURCE_RULE = "SKY-D441"
EKS_PUBLIC_ENDPOINT_RULE = "SKY-D442"

_RESOURCE_POLICY_TYPES = frozenset(
    {
        "aws_kms_key",
        "aws_kms_key_policy",
        "aws_sqs_queue_policy",
        "aws_sns_topic_policy",
        "aws_ecr_repository_policy",
        "aws_secretsmanager_secret_policy",
    }
)
PUBLIC_EXPOSURE_RESOURCES = _RESOURCE_POLICY_TYPES | {
    "aws_lambda_function_url",
    "aws_lambda_permission",
}
EKS_RESOURCES = frozenset({"aws_eks_cluster"})
RULE_RESOURCES = {
    PUBLIC_RESOURCE_RULE: PUBLIC_EXPOSURE_RESOURCES,
    EKS_PUBLIC_ENDPOINT_RULE: EKS_RESOURCES,
}
SUPPORTED_RULES = frozenset(RULE_RESOURCES)
SUPPORTED_RESOURCES = frozenset().union(*RULE_RESOURCES.values())

_SERVICE_PRINCIPAL_RE = re.compile(r"[a-z0-9][a-z0-9.-]*\.amazonaws\.com(?:\.cn)?\Z")
_AWS_ACCOUNT_OR_ARN_RE = re.compile(
    r"(?:[0-9]{12}|arn:(?:aws|aws-cn|aws-us-gov):iam::[0-9]{12}:(?:root|(?:user|role)/[A-Za-z0-9+=,.@_/-]+))\Z"
)
_MESSAGES = {
    PUBLIC_RESOURCE_RULE: (
        "Terraform declares unauthenticated or unconditional wildcard public "
        "access to an AWS serverless function, key, secret, queue, topic, or "
        "container registry. Restrict Principal, authorization_type, or conditions."
    ),
    EKS_PUBLIC_ENDPOINT_RULE: (
        "Terraform exposes an Amazon EKS cluster API endpoint publicly without "
        "restricting public_access_cidrs. Disable endpoint_public_access or "
        "restrict public_access_cidrs to trusted networks."
    ),
}


def _evaluate_lambda_function_url(
    project: Project, resource: Resource
) -> dict[str, Any]:
    auth = project.resolve(resource.attributes.get("authorization_type"), resource)
    if auth == "NONE":
        return _result(
            "unsafe",
            "Lambda function URL sets authorization_type to NONE",
            authorization_type="NONE",
        )
    if auth == "AWS_IAM":
        return _result(
            "safe",
            "Lambda function URL requires AWS_IAM authorization",
            authorization_type="AWS_IAM",
        )
    return _result("unknown", "Lambda function URL authorization_type is unresolved")


def _has_scoping_lambda_guard(project: Project, resource: Resource) -> bool | None:
    attrs = resource.attributes
    has_guard = False
    for key in ("source_arn", "source_account", "principal_org_id"):
        if key not in attrs:
            continue
        val = project.resolve(attrs[key], resource)
        if is_unknown(val):
            return None
        if isinstance(val, str) and val.strip() and val.strip() != "*":
            has_guard = True
    return has_guard


def _evaluate_lambda_permission(
    project: Project, resource: Resource
) -> dict[str, Any]:
    principal = project.resolve(resource.attributes.get("principal"), resource)
    if principal == "*":
        guarded = _has_scoping_lambda_guard(project, resource)
        if guarded is True:
            return _result(
                "safe",
                "Wildcard Lambda permission is scoped by source_arn/source_account/org",
            )
        if guarded is None:
            return _result("unknown", "Lambda permission scoping condition is unresolved")
        return _result(
            "unsafe",
            "Lambda permission grants public principal '*' without source scope",
            principal="*",
        )
    if isinstance(principal, str) and (
        _SERVICE_PRINCIPAL_RE.fullmatch(principal)
        or _AWS_ACCOUNT_OR_ARN_RE.fullmatch(principal)
    ):
        return _result(
            "safe",
            "Lambda permission grants access to a concrete AWS service or account",
            principal=principal,
        )
    return _result("unknown", "Lambda permission principal is unresolved or unsupported")


def _classify_resource_statement(
    stmt: dict[str, Any], project: Project, resource: Resource
) -> str:
    effect = stmt.get("Effect")
    if effect == "Deny":
        return "deny"
    if effect != "Allow":
        return "unknown"
    has_cond = _nonempty_condition(stmt)
    if has_cond is None:
        return "unknown"
    if "NotPrincipal" in stmt:
        return "unknown" if has_cond else "public"
    principal = _classify_trust_principal(stmt.get("Principal"), project, resource)
    if principal["kind"] == "public":
        return "unknown" if has_cond else "public"
    return "unknown" if principal["kind"] == "unknown" else "safe"


def _summarize_resource_statuses(statuses: list[str]) -> dict[str, Any]:
    public_indexes = [idx for idx, st in enumerate(statuses) if st == "public"]
    if public_indexes:
        if "deny" in statuses:
            return _result(
                "unknown",
                "Resource policy has both public Allow and explicit Deny statements",
            )
        return _result(
            "unsafe",
            "Unconditional wildcard Principal grant in AWS resource policy",
            statement_indexes=public_indexes,
        )
    if "unknown" in statuses:
        return _result(
            "unknown", "One or more resource policy statements could not be evaluated"
        )
    return _result("safe", "Resource policy grants access only to nonpublic principals")


def _evaluate_resource_policy(project: Project, resource: Resource) -> dict[str, Any]:
    raw_policy = resource.attributes.get("policy")
    if raw_policy is None and resource.resource_type == "aws_kms_key":
        return _result(
            "safe", "KMS key omits custom policy and relies on account-root default"
        )
    statements, err = resolve_iam_policy_document(project, resource, raw_policy)
    if statements is None:
        return _result("unknown", err or "Resource policy is unresolved")
    statuses = [
        _classify_resource_statement(stmt, project, resource) for stmt in statements
    ]
    return _summarize_resource_statuses(statuses)


def _evaluate_public_exposure(project: Project, resource: Resource) -> dict[str, Any]:
    if resource.resource_type == "aws_lambda_function_url":
        return _evaluate_lambda_function_url(project, resource)
    if resource.resource_type == "aws_lambda_permission":
        return _evaluate_lambda_permission(project, resource)
    return _evaluate_resource_policy(project, resource)


def _partition_mixed_cidrs(raw_cidrs: Any) -> dict[str, Any]:
    if not isinstance(raw_cidrs, list):
        return {"cidr_blocks": raw_cidrs}
    v4: list[Any] = []
    v6: list[Any] = []
    for item in raw_cidrs:
        if isinstance(item, str):
            try:
                net = ip_network(item, strict=False)
            except ValueError:
                v4.append(item)
                continue
            (v6 if net.version == 6 else v4).append(item)
        else:
            v4.append(item)
    payload: dict[str, Any] = {}
    if v4:
        payload["cidr_blocks"] = v4
    if v6:
        payload["ipv6_cidr_blocks"] = v6
    return payload or {"cidr_blocks": []}


def _evaluate_eks_cidrs(vpc: dict[str, Any], public_access: Any) -> dict[str, Any]:
    if "public_access_cidrs" in vpc:
        world, cidrs, reason = aws._world_sources(
            _partition_mixed_cidrs(vpc["public_access_cidrs"]), modern=False
        )
        if world is True:
            return _result(
                "unsafe",
                "EKS public API endpoint allows worldwide CIDR access",
                world_cidrs=cidrs,
            )
        if world is False:
            return _result(
                "safe",
                "EKS public API endpoint restricts public_access_cidrs to non-world ranges",
            )
        return _result("unknown", reason)
    if public_access is True:
        return _result(
            "unsafe",
            "EKS public API endpoint enabled without restricting public_access_cidrs",
            endpoint_public_access=True,
        )
    return _result(
        "unknown",
        "EKS endpoint_public_access and public_access_cidrs are omitted",
    )


def _evaluate_eks_endpoint(project: Project, resource: Resource) -> dict[str, Any]:
    attrs = resource.attributes
    if "dynamic" in attrs:
        return _result("unknown", "Dynamic EKS vpc_config blocks require expansion")
    raw_vpc = project.resolve(attrs.get("vpc_config"), resource)
    blocks = (
        [raw_vpc]
        if resource.file.endswith(".tf.json") and isinstance(raw_vpc, dict)
        else raw_vpc
    )
    if not isinstance(blocks, list) or len(blocks) != 1 or not isinstance(blocks[0], dict):
        return _result("unknown", "EKS vpc_config is omitted, unresolved, or invalid")
    vpc = blocks[0]
    public_access = vpc.get("endpoint_public_access")
    if public_access is False:
        return _result("safe", "EKS public API endpoint explicitly disabled")
    if "endpoint_public_access" in vpc and public_access is not True:
        return _result("unknown", "EKS endpoint_public_access is invalid or unresolved")
    return _evaluate_eks_cidrs(vpc, public_access)


def _rule_for_resource(resource_type: str) -> tuple[str, Any] | None:
    if resource_type in PUBLIC_EXPOSURE_RESOURCES:
        return PUBLIC_RESOURCE_RULE, _evaluate_public_exposure
    if resource_type in EKS_RESOURCES:
        return EKS_PUBLIC_ENDPOINT_RULE, _evaluate_eks_endpoint
    return None


def evaluate_project(
    project: Project, *, ignore: set[str] | None = None
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    checks: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    ignored = set(ignore or ())
    for resource in project.resources:
        rule_entry = _rule_for_resource(resource.resource_type)
        if rule_entry is None or rule_entry[0] in ignored:
            continue
        rule, evaluator = rule_entry
        result = _evaluate_resource(project, resource, evaluator)
        check = {
            "rule_id": rule,
            "resource": f"{resource.resource_type}.{resource.name}",
            "resource_type": resource.resource_type,
            "file": resource.file,
            "line": resource.line,
            **result,
        }
        checks.append(check)
        if result["status"] == "unsafe":
            finding = config_finding(
                rule_id=rule,
                domain="cloud",
                provider="aws",
                name=check["resource"],
                message=_MESSAGES[rule],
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
