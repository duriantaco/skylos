"""Exhaustive unit & adversarial tests for Terraform IAM policy document resolution."""

from __future__ import annotations

import json
import pytest

from skylos.rules.config.terraform.model import Expression, Unknown, load_project
from skylos.rules.config.terraform.policy_doc import (
    MAX_POLICY_BYTES,
    MAX_STATEMENTS,
    resolve_iam_policy_document,
    resolve_json_value,
)


def _write(tmp_path, name: str, content: str):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_data_policy_document_defaults_effect_merges_principals_and_conditions(tmp_path):
    _write(
        tmp_path,
        "main.tf",
        """
data "aws_iam_policy_document" "trust" {
  statement {
    sid     = "Oidc"
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    principals {
      type        = "Federated"
      identifiers = ["arn:aws:iam::123456789012:oidc-provider/gitlab.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:acme/app:ref:refs/heads/main"]
    }
  }
}

resource "aws_iam_role" "ci" {
  name               = "ci"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}
""",
    )
    project = load_project(tmp_path)
    assert project.analysis_errors == []
    assert project.coverage["resources"] == 1
    assert len(project.data_sources) == 1
    role = project.resources[0]
    stmts, err = resolve_iam_policy_document(
        project, role, role.attributes["assume_role_policy"]
    )
    assert err is None
    assert len(stmts) == 1
    stmt = stmts[0]
    assert stmt["Effect"] == "Allow"
    assert stmt["Sid"] == "Oidc"
    assert stmt["Principal"] == {
        "Federated": [
            Expression("aws_iam_openid_connect_provider.github.arn"),
            "arn:aws:iam::123456789012:oidc-provider/gitlab.com",
        ]
    }
    assert stmt["Condition"]["StringEquals"] == {
        "token.actions.githubusercontent.com:aud": ["sts.amazonaws.com"],
        "token.actions.githubusercontent.com:sub": ["repo:acme/app:ref:refs/heads/main"],
    }


def test_data_policy_document_star_principal_converts_to_wildcard(tmp_path):
    _write(
        tmp_path,
        "main.tf",
        """
data "aws_iam_policy_document" "open" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
  }
}
resource "aws_iam_role" "r" {
  assume_role_policy = data.aws_iam_policy_document.open.json
}
""",
    )
    project = load_project(tmp_path)
    stmts, err = resolve_iam_policy_document(
        project, project.resources[0], project.resources[0].attributes["assume_role_policy"]
    )
    assert err is None
    assert stmts[0]["Principal"] == "*"


def test_source_and_override_policy_documents_merge_by_sid(tmp_path):
    _write(
        tmp_path,
        "main.tf",
        """
data "aws_iam_policy_document" "base" {
  statement {
    sid       = "Main"
    actions   = ["*"]
    resources = ["*"]
  }
  statement {
    sid       = "Logs"
    actions   = ["logs:PutLogEvents"]
    resources = ["arn:aws:logs:us-east-1:123456789012:log-group:/app:*"]
  }
}

data "aws_iam_policy_document" "override" {
  statement {
    sid       = "Main"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::artifacts/*"]
  }
}

data "aws_iam_policy_document" "combined" {
  source_policy_documents   = [data.aws_iam_policy_document.base.json]
  override_policy_documents = [data.aws_iam_policy_document.override.json]
}

resource "aws_iam_policy" "p" {
  policy = data.aws_iam_policy_document.combined.json
}
""",
    )
    project = load_project(tmp_path)
    stmts, err = resolve_iam_policy_document(
        project, project.resources[0], project.resources[0].attributes["policy"]
    )
    assert err is None
    assert len(stmts) == 2
    assert stmts[0]["Sid"] == "Main"
    assert stmts[0]["Action"] == ["s3:GetObject"]
    assert stmts[1]["Sid"] == "Logs"


def test_cyclic_data_policy_documents_fail_closed_without_recursion(tmp_path):
    _write(
        tmp_path,
        "main.tf",
        """
data "aws_iam_policy_document" "a" {
  source_policy_documents = [data.aws_iam_policy_document.b.json]
}
data "aws_iam_policy_document" "b" {
  source_policy_documents = [data.aws_iam_policy_document.a.json]
}
resource "aws_iam_policy" "p" {
  policy = data.aws_iam_policy_document.a.json
}
""",
    )
    project = load_project(tmp_path)
    stmts, err = resolve_iam_policy_document(
        project, project.resources[0], project.resources[0].attributes["policy"]
    )
    assert stmts is None
    assert "Cyclic" in (err or "")


def test_duplicate_data_source_marks_project_incomplete(tmp_path):
    _write(
        tmp_path,
        "main.tf",
        """
data "aws_iam_policy_document" "dup" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::a/*"]
  }
}
data "aws_iam_policy_document" "dup" {
  statement {
    actions   = ["*"]
    resources = ["*"]
  }
}
""",
    )
    project = load_project(tmp_path)
    assert project.coverage["status"] == "incomplete"
    assert any(
        e["kind"] == "terraform_duplicate_data_source" for e in project.analysis_errors
    )


def test_local_holding_jsonencode_and_nested_local_references_resolve(tmp_path):
    _write(
        tmp_path,
        "locals.tf",
        """
locals {
  actions = ["s3:GetObject"]
  policy_doc = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = local.actions
      Resource = "arn:aws:s3:::bucket/*"
    }]
  })
}
resource "aws_iam_policy" "p" {
  policy = local.policy_doc
}
""",
    )
    project = load_project(tmp_path)
    stmts, err = resolve_iam_policy_document(
        project, project.resources[0], project.resources[0].attributes["policy"]
    )
    assert err is None
    assert stmts == [
        {
            "Effect": "Allow",
            "Action": ["s3:GetObject"],
            "Resource": "arn:aws:s3:::bucket/*",
        }
    ]


def test_tf_json_data_policy_document_resolves(tmp_path):
    _write(
        tmp_path,
        "main.tf.json",
        json.dumps(
            {
                "data": {
                    "aws_iam_policy_document": {
                        "admin": {
                            "statement": {
                                "actions": ["*"],
                                "resources": ["*"],
                            }
                        }
                    }
                },
                "resource": {
                    "aws_iam_policy": {
                        "p": {"policy": "${data.aws_iam_policy_document.admin.json}"}
                    }
                },
            }
        ),
    )
    project = load_project(tmp_path)
    assert project.analysis_errors == []
    stmts, err = resolve_iam_policy_document(
        project, project.resources[0], project.resources[0].attributes["policy"]
    )
    assert err is None
    assert stmts == [{"Effect": "Allow", "Action": ["*"], "Resource": ["*"]}]


@pytest.mark.parametrize(
    "body",
    [
        'policy = jsonencode({ Version = "2012-10-17", Version = "2008-10-17", Statement = [] })',
        'policy = "{\\"Version\\": \\"2012-10-17\\", \\"Statement\\": [{\\"Effect\\": \\"Allow\\", \\"Effect\\": \\"Deny\\"}]}"',
        'policy = "{\\"Version\\": \\"2012-10-17\\", \\"Statement\\": NaN}"',
        "policy = var.external_policy",
        'policy = file("${path.module}/policy.json")',
    ],
)
def test_adversarial_malformed_or_dynamic_policies_fail_closed(tmp_path, body):
    _write(tmp_path, "main.tf", f'resource "aws_iam_policy" "p" {{\n  {body}\n}}\n')
    project = load_project(tmp_path)
    stmts, err = resolve_iam_policy_document(
        project, project.resources[0], project.resources[0].attributes["policy"]
    )
    assert stmts is None
    assert err


def test_policy_byte_and_statement_budgets_fail_closed(tmp_path):
    huge = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "a" * 1000}
                for _ in range(80)
            ],
        }
    )
    assert len(huge.encode("utf-8")) > MAX_POLICY_BYTES
    _write(
        tmp_path,
        "main.tf.json",
        json.dumps({"resource": {"aws_iam_policy": {"huge": {"policy": huge}}}}),
    )
    project = load_project(tmp_path)
    stmts, err = resolve_iam_policy_document(
        project, project.resources[0], project.resources[0].attributes["policy"]
    )
    assert stmts is None
    assert "budget" in (err or "").lower()

    many = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}
                for _ in range(MAX_STATEMENTS + 1)
            ],
        }
    )
    sub = tmp_path / "many"
    _write(
        sub,
        "main.tf.json",
        json.dumps({"resource": {"aws_iam_policy": {"many": {"policy": many}}}}),
    )
    project2 = load_project(sub)
    stmts2, err2 = resolve_iam_policy_document(
        project2, project2.resources[0], project2.resources[0].attributes["policy"]
    )
    assert stmts2 is None
    assert err2


def test_data_policy_document_dynamic_or_duplicate_condition_fails_closed(tmp_path):
    _write(
        tmp_path,
        "main.tf",
        """
data "aws_iam_policy_document" "dyn" {
  dynamic "statement" {
    for_each = var.rules
    content {
      actions   = ["s3:GetObject"]
      resources = ["*"]
    }
  }
}
data "aws_iam_policy_document" "dupcond" {
  statement {
    actions   = ["sts:AssumeRoleWithWebIdentity"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["a"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["b"]
    }
  }
}
resource "aws_iam_policy" "p1" {
  policy = data.aws_iam_policy_document.dyn.json
}
resource "aws_iam_policy" "p2" {
  policy = data.aws_iam_policy_document.dupcond.json
}
""",
    )
    project = load_project(tmp_path)
    for res in project.resources:
        stmts, err = resolve_iam_policy_document(
            project, res, res.attributes["policy"]
        )
        assert stmts is None
        assert err


def test_template_string_preserves_unknown_with_raw_text(tmp_path):
    _write(
        tmp_path,
        "main.tf",
        """
resource "aws_iam_policy" "p" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "iam:PutRolePolicy"
      Resource = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/*"
    }]
  })
}
""",
    )
    project = load_project(tmp_path)
    doc, err = resolve_json_value(
        project, project.resources[0], project.resources[0].attributes["policy"]
    )
    assert err is None
    res_val = doc["Statement"][0]["Resource"]
    assert isinstance(res_val, Unknown)
    assert res_val.raw == "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/*"


def test_parenthesized_literals_and_locals_inside_jsonencode(tmp_path):
    _write(
        tmp_path,
        "main.tf",
        """
locals {
  sub = "repo:acme/app:ref:refs/heads/main"
}
resource "aws_iam_role" "ci" {
  name = "ci"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = "sts:AssumeRoleWithWebIdentity"
      Principal = {
        Federated = ("arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com")
      }
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = ("sts.amazonaws.com")
          "token.actions.githubusercontent.com:sub" = (local.sub)
        }
      }
    }]
  })
}
""",
    )
    project = load_project(tmp_path)
    stmts, err = resolve_iam_policy_document(
        project, project.resources[0], project.resources[0].attributes["assume_role_policy"]
    )
    assert err is None
    assert stmts[0]["Condition"]["StringEquals"] == {
        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
        "token.actions.githubusercontent.com:sub": "repo:acme/app:ref:refs/heads/main",
    }
    assert stmts[0]["Principal"] == {
        "Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
    }

