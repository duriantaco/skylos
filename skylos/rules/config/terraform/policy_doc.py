"""Bounded resolver for Terraform AWS IAM policy documents.

Supports literal JSON strings, literal/local-backed ``jsonencode(...)``,
``.tf.json`` structured values, and local ``data "aws_iam_policy_document"``
declarations (including ``source_policy_documents`` and
``override_policy_documents``) without executing Terraform or contacting AWS.
"""

from __future__ import annotations

import re
from typing import Any

from skylos.rules.config.terraform.hcl_json import (
    MAX_POLICY_BYTES,
    resolve_json_value,
    resolve_tree_locals,
)
from skylos.rules.config.terraform.model import (
    DataSource,
    Expression,
    Project,
    Resource,
    is_unknown,
)

MAX_STATEMENTS = 128
MAX_POLICY_VALUES = 128
MAX_DOC_CHAIN_DEPTH = 16

_DATA_POLICY_REF = re.compile(
    r"data\.aws_iam_policy_document\.([A-Za-z_][A-Za-z0-9_-]*)(?:\[0\])?\.json\Z"
)
_SUPPORTED_DOC_KEYS = frozenset(
    {
        "policy_id",
        "version",
        "statement",
        "source_policy_documents",
        "override_policy_documents",
        "source_json",
        "override_json",
        "count",
        "for_each",
        "provider",
        "depends_on",
        "lifecycle",
    }
)
_SUPPORTED_STATEMENT_KEYS = frozenset(
    {
        "sid",
        "effect",
        "actions",
        "not_actions",
        "resources",
        "not_resources",
        "principals",
        "not_principals",
        "condition",
    }
)
_ACTION_RESOURCE_MAP = (
    ("actions", "Action"),
    ("not_actions", "NotAction"),
    ("resources", "Resource"),
    ("not_resources", "NotResource"),
)
_PRINCIPAL_MAP = (
    ("principals", "Principal"),
    ("not_principals", "NotPrincipal"),
)

__all__ = [
    "MAX_POLICY_BYTES",
    "MAX_POLICY_VALUES",
    "MAX_STATEMENTS",
    "resolve_iam_policy_document",
    "resolve_json_value",
]


def _as_block_list(value: Any, *, is_json_file: bool) -> list[dict[str, Any]] | None:
    if value is None:
        return []
    if is_json_file and isinstance(value, dict):
        return [value]
    if isinstance(value, list) and all(isinstance(item, dict) for item in value):
        return value
    return None


def _find_policy_data_source(
    project: Project, module: Any, name: str
) -> DataSource | None:
    for data_source in project.data_sources:
        if (
            data_source.module == module
            and data_source.data_type == "aws_iam_policy_document"
            and data_source.name == name
        ):
            return data_source
    return None


def _convert_principals(
    blocks: list[dict[str, Any]],
    project: Project,
    data_source: DataSource,
) -> Any:
    if not blocks:
        return None
    grouped: dict[str, list[Any]] = {}
    for block in blocks:
        if set(block) - {"type", "identifiers"}:
            raise ValueError("Unsupported principals attribute in policy document")
        principal_type = project.resolve(block.get("type"), data_source)
        raw_ids = resolve_tree_locals(block.get("identifiers"), project, data_source)
        if not isinstance(principal_type, str) or not isinstance(raw_ids, list):
            raise ValueError("Unresolved principals block in policy document")
        if not 1 <= len(raw_ids) <= MAX_POLICY_VALUES:
            raise ValueError("Invalid principals identifiers in policy document")
        grouped.setdefault(principal_type, []).extend(raw_ids)
    if set(grouped) == {"*"} and grouped["*"] == ["*"]:
        return "*"
    return grouped


def _valid_condition_parts(test: Any, variable: Any, values: Any) -> bool:
    return (
        isinstance(test, str)
        and isinstance(variable, str)
        and isinstance(values, list)
        and 1 <= len(values) <= MAX_POLICY_VALUES
    )


def _convert_conditions(
    blocks: list[dict[str, Any]],
    project: Project,
    data_source: DataSource,
) -> dict[str, dict[str, list[Any]]] | None:
    if not blocks:
        return None
    conditions: dict[str, dict[str, list[Any]]] = {}
    for block in blocks:
        if set(block) - {"test", "variable", "values"}:
            raise ValueError("Unsupported condition attribute in policy document")
        test = project.resolve(block.get("test"), data_source)
        variable = project.resolve(block.get("variable"), data_source)
        values = resolve_tree_locals(block.get("values"), project, data_source)
        if not _valid_condition_parts(test, variable, values):
            raise ValueError("Unresolved condition block in policy document")
        bucket = conditions.setdefault(test, {})
        if variable in bucket:
            raise ValueError("Duplicate condition operator and variable")
        bucket[variable] = values
    return conditions


def _populate_statement_blocks(
    statement: dict[str, Any],
    block: dict[str, Any],
    project: Project,
    data_source: DataSource,
) -> None:
    is_json = data_source.file.endswith(".tf.json")
    for hcl_key, iam_key in _ACTION_RESOURCE_MAP:
        if hcl_key in block:
            statement[iam_key] = resolve_tree_locals(
                block[hcl_key], project, data_source
            )
    for hcl_key, iam_key in _PRINCIPAL_MAP:
        if hcl_key not in block:
            continue
        sub_blocks = _as_block_list(block[hcl_key], is_json_file=is_json)
        if sub_blocks is None:
            raise ValueError(f"Invalid {hcl_key} block")
        converted = _convert_principals(sub_blocks, project, data_source)
        if converted is not None:
            statement[iam_key] = converted
    if "condition" in block:
        cond_blocks = _as_block_list(block["condition"], is_json_file=is_json)
        if cond_blocks is None:
            raise ValueError("Invalid condition block")
        converted_cond = _convert_conditions(cond_blocks, project, data_source)
        if converted_cond is not None:
            statement["Condition"] = converted_cond


def _convert_data_statement(
    block: dict[str, Any],
    project: Project,
    data_source: DataSource,
) -> dict[str, Any]:
    if set(block) - _SUPPORTED_STATEMENT_KEYS:
        raise ValueError("Unsupported statement attribute in policy document")
    statement: dict[str, Any] = {}
    if "sid" in block:
        sid = project.resolve(block["sid"], data_source)
        if not isinstance(sid, str):
            raise ValueError("Unresolved statement sid")
        statement["Sid"] = sid
    effect = (
        project.resolve(block["effect"], data_source) if "effect" in block else "Allow"
    )
    if effect not in ("Allow", "Deny"):
        raise ValueError("Invalid or unresolved statement effect")
    statement["Effect"] = effect
    _populate_statement_blocks(statement, block, project, data_source)
    return statement


def _merge_policy_statements(
    base: list[dict[str, Any]], incoming: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    merged = list(base)
    sid_index = {
        stmt["Sid"]: idx
        for idx, stmt in enumerate(merged)
        if isinstance(stmt.get("Sid"), str) and stmt["Sid"]
    }
    for stmt in incoming:
        sid = stmt.get("Sid")
        has_sid = isinstance(sid, str) and bool(sid)
        if has_sid and sid in sid_index:
            merged[sid_index[sid]] = stmt
        else:
            if has_sid:
                sid_index[sid] = len(merged)
            merged.append(stmt)
        if len(merged) > MAX_STATEMENTS:
            raise ValueError("Merged policy statement budget exhausted")
    return merged


def _resolve_layered_docs(
    raw_items: Any,
    project: Project,
    data_source: DataSource,
    *,
    seen: frozenset[tuple[Any, str]],
    depth: int,
) -> list[dict[str, Any]]:
    items = resolve_tree_locals(raw_items, project, data_source)
    if not isinstance(items, list):
        raise ValueError("Policy document list is unresolved")
    statements: list[dict[str, Any]] = []
    for item in items:
        doc, err = resolve_iam_policy_document(
            project, data_source, item, _seen=seen, _depth=depth + 1
        )
        if doc is None:
            raise ValueError(err or "Unresolved layered policy document")
        statements = _merge_policy_statements(statements, doc)
    return statements


def _validate_policy_data_source(
    project: Project, data_source: DataSource | None
) -> str | None:
    if data_source is None:
        return "Referenced aws_iam_policy_document not found in module"
    if project.instance_status(data_source) != "present":
        return "aws_iam_policy_document instance expansion is absent or unresolved"
    if project.aws_provider_status(data_source) is not True:
        return "aws_iam_policy_document provider identity is unresolved"
    attrs = data_source.attributes
    if "dynamic" in attrs or set(attrs) - _SUPPORTED_DOC_KEYS:
        return "aws_iam_policy_document uses dynamic or unsupported blocks"
    if "version" in attrs and project.resolve(attrs["version"], data_source) not in (
        "2008-10-17",
        "2012-10-17",
    ):
        return "Unsupported aws_iam_policy_document version"
    return None


def _resolve_single_doc_attr(
    attr_name: str,
    project: Project,
    data_source: DataSource,
    *,
    seen: frozenset[tuple[Any, str]],
    depth: int,
) -> list[dict[str, Any]]:
    attrs = data_source.attributes
    if attr_name not in attrs:
        return []
    doc, err = resolve_iam_policy_document(
        project, data_source, attrs[attr_name], _seen=seen, _depth=depth + 1
    )
    if doc is None:
        raise ValueError(err or f"Unresolved {attr_name}")
    return doc


def _assemble_data_policy_statements(
    project: Project,
    data_source: DataSource,
    seen: frozenset[tuple[Any, str]],
    depth: int,
) -> list[dict[str, Any]]:
    attrs = data_source.attributes
    statements = _resolve_single_doc_attr(
        "source_json", project, data_source, seen=seen, depth=depth
    )
    if "source_policy_documents" in attrs:
        statements = _merge_policy_statements(
            statements,
            _resolve_layered_docs(
                attrs["source_policy_documents"],
                project,
                data_source,
                seen=seen,
                depth=depth,
            ),
        )
    raw_stmts = _as_block_list(
        attrs.get("statement"), is_json_file=data_source.file.endswith(".tf.json")
    )
    if raw_stmts is None:
        raise ValueError("Invalid statement block list in aws_iam_policy_document")
    local_stmts = [
        _convert_data_statement(block, project, data_source) for block in raw_stmts
    ]
    statements = _merge_policy_statements(statements, local_stmts)
    statements = _merge_policy_statements(
        statements,
        _resolve_single_doc_attr(
            "override_json", project, data_source, seen=seen, depth=depth
        ),
    )
    if "override_policy_documents" in attrs:
        statements = _merge_policy_statements(
            statements,
            _resolve_layered_docs(
                attrs["override_policy_documents"],
                project,
                data_source,
                seen=seen,
                depth=depth,
            ),
        )
    return statements


def _resolve_policy_data_source(
    project: Project,
    resource: Resource | DataSource,
    name: str,
    *,
    seen: frozenset[tuple[Any, str]],
    depth: int,
) -> tuple[list[dict[str, Any]] | None, str | None]:
    if depth > MAX_DOC_CHAIN_DEPTH:
        return None, "Policy document reference depth exceeded"
    key = (resource.module, name)
    if key in seen:
        return None, "Cyclic aws_iam_policy_document reference"
    data_source = _find_policy_data_source(project, resource.module, name)
    validation_err = _validate_policy_data_source(project, data_source)
    if validation_err is not None or data_source is None:
        return None, validation_err
    try:
        statements = _assemble_data_policy_statements(
            project, data_source, seen | {key}, depth
        )
    except ValueError as exc:
        return None, str(exc)
    if not statements:
        return None, "aws_iam_policy_document declares no statements"
    return statements, None


def _is_valid_statement_list(statements: Any) -> bool:
    return (
        isinstance(statements, list)
        and 1 <= len(statements) <= MAX_STATEMENTS
        and all(isinstance(stmt, dict) for stmt in statements)
    )


def _validate_policy_envelope(
    document: Any,
) -> tuple[list[dict[str, Any]] | None, str | None]:
    if not isinstance(document, dict) or set(document) - {"Version", "Id", "Statement"}:
        return None, "Unsupported IAM policy document shape"
    if "Id" in document and not isinstance(document["Id"], str):
        return None, "Invalid IAM policy Id"
    if "Version" in document and document["Version"] not in ("2008-10-17", "2012-10-17"):
        return None, "Unsupported IAM policy Version"
    raw_stmts = document.get("Statement")
    statements = [raw_stmts] if isinstance(raw_stmts, dict) else raw_stmts
    if not _is_valid_statement_list(statements):
        return None, "IAM policy Statement list is missing, invalid, or over budget"
    return statements, None


def resolve_iam_policy_document(
    project: Project,
    resource: Resource | DataSource,
    raw: Any,
    *,
    _seen: frozenset[tuple[Any, str]] = frozenset(),
    _depth: int = 0,
) -> tuple[list[dict[str, Any]] | None, str | None]:
    """Resolve an IAM policy attribute to a canonical list of Statement dicts."""
    if raw is None:
        return None, "Policy attribute is omitted"
    looked_up = project.lookup_local_raw(raw, resource)
    if is_unknown(looked_up):
        return None, f"Policy is unresolved ({looked_up.reason})"
    if isinstance(looked_up, Expression):
        match = _DATA_POLICY_REF.fullmatch(looked_up.text.strip())
        if match is not None:
            return _resolve_policy_data_source(
                project, resource, match.group(1), seen=_seen, depth=_depth
            )
    document, error = resolve_json_value(project, resource, looked_up)
    if document is None:
        return None, error
    return _validate_policy_envelope(document)
