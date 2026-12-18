"""Thorough edge-case & adversarial tests for SKY-D438, D439, D441, D442, D443."""

from __future__ import annotations

import json
import pytest

from skylos.rules.config.terraform.scanner import scan_terraform


def _scan(tmp_path, source: str, *, filename: str = "main.tf", **kwargs):
    path = tmp_path / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    coverage, errors = {}, []
    findings = scan_terraform(
        tmp_path,
        configuration_coverage=coverage,
        analysis_errors=errors,
        **kwargs,
    )
    return findings, coverage["terraform"], errors


def _checks_for(coverage: dict, rule_id: str) -> list[dict]:
    return [c for c in coverage["checks"] if c["rule_id"] == rule_id]


# ---------------------------------------------------------------------------
# SKY-D438: IAM wildcard / privilege escalation policies
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "resource_block",
    [
        """
resource "aws_iam_policy" "p" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}
""",
        """
resource "aws_iam_role_policy" "p" {
  role = "app"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*:*", Resource = "*" }]
  })
}
""",
        """
resource "aws_iam_user_policy" "p" {
  user = "dev"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "IAM:Put*", Resource = "arn:aws:iam::123456789012:role/*" }]
  })
}
""",
        """
resource "aws_iam_group_policy" "p" {
  group = "ops"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "iam:*RolePolicy", Resource = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/*" }]
  })
}
""",
        """
resource "aws_iam_policy" "p" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:Assume*", Resource = "*" }]
  })
}
""",
        """
resource "aws_iam_policy" "p" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "iam:PassRole", Resource = "*" },
      { Effect = "Allow", Action = "lambda:CreateFunction", Resource = "*" }
    ]
  })
}
""",
        """
resource "aws_iam_policy" "p" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", NotAction = ["iam:*"], Resource = "*" }]
  })
}
""",
        """
resource "aws_iam_policy" "p" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", NotResource = "arn:aws:s3:::protected/*", Condition = {} }]
  })
}
""",
        """
resource "aws_iam_role" "r" {
  name = "inline-admin"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  inline_policy {
    name = "admin"
    policy = jsonencode({
      Version = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "iam:UpdateAssumeRolePolicy", Resource = "*" }]
    })
  }
}
""",
        """
data "aws_iam_policy_document" "esc" {
  statement {
    actions   = ["iam:CreatePolicyVersion"]
    resources = ["arn:aws:iam::*:policy/*"]
  }
}
resource "aws_iam_policy" "p" {
  policy = data.aws_iam_policy_document.esc.json
}
""",
    ],
)
def test_d438_flags_wildcard_and_escalation_variants(tmp_path, resource_block):
    findings, coverage, errors = _scan(tmp_path, resource_block)
    assert errors == []
    d438 = [f for f in findings if f["rule_id"] == "SKY-D438"]
    assert len(d438) == 1
    assert any(c["status"] == "unsafe" for c in _checks_for(coverage, "SKY-D438"))


@pytest.mark.parametrize(
    "resource_block",
    [
        """
resource "aws_iam_policy" "readonly_iam" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["iam:Get*", "iam:List*"], Resource = "*" }]
  })
}
""",
        """
resource "aws_iam_policy" "scoped_assume" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Resource = "arn:aws:iam::123456789012:role/readonly" }]
  })
}
""",
        """
resource "aws_iam_policy" "scoped_passrole_service" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = "iam:PassRole"
        Resource = "*"
        Condition = { StringEquals = { "iam:PassedToService" = "ecs-tasks.amazonaws.com" } }
      },
      { Effect = "Allow", Action = "ecs:RunTask", Resource = "*" }
    ]
  })
}
""",
        """
resource "aws_iam_policy" "scoped_passrole_arn" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "iam:PassRole", Resource = "arn:aws:iam::123456789012:role/app-exec" },
      { Effect = "Allow", Action = "lambda:CreateFunction", Resource = "*" }
    ]
  })
}
""",
        """
resource "aws_iam_policy" "pure_deny_guardrail" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Deny", Action = "*", Resource = "*" }]
  })
}
""",
        """
resource "aws_iam_policy" "bucket_wildcard_action" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "arn:aws:s3:::my-app-bucket/*" }]
  })
}
""",
        """
data "aws_iam_policy_document" "base" {
  statement {
    sid       = "Admin"
    actions   = ["*"]
    resources = ["*"]
  }
}
data "aws_iam_policy_document" "override" {
  statement {
    sid       = "Admin"
    actions   = ["logs:PutLogEvents"]
    resources = ["arn:aws:logs:us-east-1:123456789012:log-group:/app:*"]
  }
}
data "aws_iam_policy_document" "final" {
  source_policy_documents   = [data.aws_iam_policy_document.base.json]
  override_policy_documents = [data.aws_iam_policy_document.override.json]
}
resource "aws_iam_policy" "p" {
  policy = data.aws_iam_policy_document.final.json
}
""",
    ],
)
def test_d438_safe_twins_stay_clean(tmp_path, resource_block):
    findings, coverage, errors = _scan(tmp_path, resource_block)
    assert errors == []
    assert [f for f in findings if f["rule_id"] == "SKY-D438"] == []
    assert all(c["status"] == "safe" for c in _checks_for(coverage, "SKY-D438"))


def test_d438_explicit_deny_and_condition_stay_unknown_not_fp(tmp_path):
    source = """
resource "aws_iam_policy" "mixed_deny" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "*", Resource = "*" },
      { Effect = "Deny", Action = "iam:*", Resource = "*" }
    ]
  })
}
resource "aws_iam_policy" "conditioned" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "*"
      Resource  = "*"
      Condition = { StringEquals = { "aws:RequestedRegion" = "us-east-1" } }
    }]
  })
}
"""
    findings, coverage, errors = _scan(tmp_path, source, required_rules="SKY-D438")
    assert [f for f in findings if f["rule_id"] == "SKY-D438"] == []
    checks = _checks_for(coverage, "SKY-D438")
    assert len(checks) == 2
    assert all(c["status"] == "unknown" for c in checks)
    assert [e["required_rule"] for e in errors] == ["SKY-D438"]


# ---------------------------------------------------------------------------
# SKY-D439: IAM role trust policy (public principal & OIDC subject bypasses)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "source",
    [
        """
resource "aws_iam_role" "pub" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = "*", Action = "sts:AssumeRole" }]
  })
}
""",
        """
resource "aws_iam_role" "pub_aws" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = "*" }, Action = "sts:AssumeRole" }]
  })
}
""",
        """
resource "aws_iam_role" "not_principal" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", NotPrincipal = { AWS = "arn:aws:iam::123456789012:root" }, Action = "sts:AssumeRole" }]
  })
}
""",
        # GitHub OIDC checking ONLY aud (missing sub!) via aws_iam_openid_connect_provider ref
        """
resource "aws_iam_openid_connect_provider" "github" {
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1"]
}
resource "aws_iam_role" "gh_no_sub" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
      Condition = { StringEquals = { "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com" } }
    }]
  })
}
""",
        # GitHub OIDC org wildcard repo:acme/*
        """
data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:oidc-provider/token.actions.githubusercontent.com"]
    }
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:acme/*"]
    }
  }
}
resource "aws_iam_role" "gh_org_wild" {
  assume_role_policy = data.aws_iam_policy_document.trust.json
}
""",
        # Prefix-confusion bypass: repo:acme/app* (missing colon!)
        """
resource "aws_iam_role" "gh_prefix_confusion" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
      Condition = { StringLike = { "token.actions.githubusercontent.com:sub" = "repo:acme/app*" } }
    }]
  })
}
""",
        # OR-list poisoning: one tight entry + one org wildcard
        """
resource "aws_iam_role" "gh_or_poison" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
      Condition = {
        StringLike = {
          "token.actions.githubusercontent.com:sub" = [
            "repo:acme/app:ref:refs/heads/main",
            "repo:acme/*"
          ]
        }
      }
    }]
  })
}
""",
        # ForAllValues vacuous-truth bypass (missing Null: false guard!)
        """
resource "aws_iam_role" "gh_forall_bypass" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
      Condition = {
        "ForAllValues:StringEquals" = {
          "token.actions.githubusercontent.com:sub" = "repo:acme/app:ref:refs/heads/main"
        }
      }
    }]
  })
}
""",
        # StringEqualsIfExists bypass (missing Null: false guard!)
        """
resource "aws_iam_role" "gh_ifexists_bypass" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
      Condition = {
        StringEqualsIfExists = {
          "token.actions.githubusercontent.com:sub" = "repo:acme/app:ref:refs/heads/main"
        }
      }
    }]
  })
}
""",
        # Negation-only StringNotEquals does not create a positive allowlist
        """
resource "aws_iam_role" "gh_neg_only" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
      Condition = { StringNotEquals = { "token.actions.githubusercontent.com:sub" = "repo:evil/repo:*" } }
    }]
  })
}
""",
        # EKS IRSA missing sub (only aud -> any pod in any namespace!)
        """
resource "aws_iam_role" "eks_irsa_open" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/ABCDEF123456" }
      Condition = { StringEquals = { "oidc.eks.us-east-1.amazonaws.com/id/ABCDEF123456:aud" = "sts.amazonaws.com" } }
    }]
  })
}
""",
        # GitLab OIDC group wildcard
        """
resource "aws_iam_role" "gitlab_open" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/gitlab.com" }
      Condition = { StringLike = { "gitlab.com:sub" = "project_path:mygroup/*:ref_type:branch:ref:main" } }
    }]
  })
}
""",
    ],
)
def test_d439_flags_public_and_oidc_trust_bypasses(tmp_path, source):
    findings, coverage, errors = _scan(tmp_path, source)
    assert errors == []
    d439 = [f for f in findings if f["rule_id"] == "SKY-D439"]
    assert len(d439) == 1
    assert any(c["status"] == "unsafe" for c in _checks_for(coverage, "SKY-D439"))


@pytest.mark.parametrize(
    "source",
    [
        # Same-account root & AWS service principals
        """
resource "aws_iam_role" "svc" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" },
      { Effect = "Allow", Principal = { AWS = "arn:aws:iam::123456789012:root" }, Action = "sts:AssumeRole" }
    ]
  })
}
""",
        # Tight GitHub OIDC StringEquals
        """
resource "aws_iam_role" "gh_tight" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = "repo:acme/app:ref:refs/heads/main"
        }
      }
    }]
  })
}
""",
        # ForAllValues properly guarded with Null: false
        """
resource "aws_iam_role" "gh_forall_guarded" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
      Condition = {
        "ForAllValues:StringEquals" = {
          "token.actions.githubusercontent.com:sub" = "repo:acme/app:ref:refs/heads/main"
        }
        Null = {
          "token.actions.githubusercontent.com:sub" = "false"
        }
      }
    }]
  })
}
""",
        # Conjunction (AND) of sub + concrete repository narrows cross-repo wildcard
        """
resource "aws_iam_role" "gh_and_repo" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
      Condition = {
        StringLike   = { "token.actions.githubusercontent.com:sub" = "repo:acme/*" }
        StringEquals = { "token.actions.githubusercontent.com:repository" = "acme/app" }
      }
    }]
  })
}
""",
        # Custom GitHub OIDC sub template with StringEquals
        """
resource "aws_iam_role" "gh_custom_sub" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
      Condition = { StringEquals = { "token.actions.githubusercontent.com:sub" = "repository_id:987654:environment:prod" } }
    }]
  })
}
""",
        # Tight EKS IRSA
        """
resource "aws_iam_role" "eks_irsa_safe" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/ABCDEF123456" }
      Condition = {
        StringEquals = {
          "oidc.eks.us-east-1.amazonaws.com/id/ABCDEF123456:aud" = "sts.amazonaws.com"
          "oidc.eks.us-east-1.amazonaws.com/id/ABCDEF123456:sub" = "system:serviceaccount:kube-system:alb"
        }
      }
    }]
  })
}
""",
        # SAML federated trust is not OIDC
        """
resource "aws_iam_role" "saml" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithSAML"
      Principal = { Federated = "arn:aws:iam::123456789012:saml-provider/Okta" }
      Condition = { StringEquals = { "SAML:aud" = "https://signin.aws.amazon.com/saml" } }
    }]
  })
}
""",
    ],
)
def test_d439_safe_twins_stay_clean(tmp_path, source):
    findings, coverage, errors = _scan(tmp_path, source)
    assert errors == []
    assert [f for f in findings if f["rule_id"] == "SKY-D439"] == []
    assert all(c["status"] == "safe" for c in _checks_for(coverage, "SKY-D439"))


# ---------------------------------------------------------------------------
# SKY-D441: Public Lambda / KMS / SQS / SNS / ECR / SecretsManager policies
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "source",
    [
        'resource "aws_lambda_function_url" "u" {\n  function_name = "fn"\n  authorization_type = "NONE"\n}\n',
        'resource "aws_lambda_permission" "p" {\n  action = "lambda:InvokeFunction"\n  function_name = "fn"\n  principal = "*"\n}\n',
        'resource "aws_lambda_permission" "p2" {\n  action = "lambda:InvokeFunction"\n  function_name = "fn"\n  principal = "*"\n  source_arn = "*"\n}\n',
        """
resource "aws_kms_key" "k" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = "*" }, Action = "kms:*", Resource = "*" }]
  })
}
""",
        """
data "aws_iam_policy_document" "pub" {
  statement {
    actions   = ["sqs:SendMessage"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
  }
}
resource "aws_sqs_queue_policy" "q" {
  queue_url = "https://sqs.us-east-1.amazonaws.com/123456789012/q"
  policy    = data.aws_iam_policy_document.pub.json
}
""",
        """
resource "aws_secretsmanager_secret_policy" "s" {
  secret_arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:db"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = "*", Action = "secretsmanager:GetSecretValue", Resource = "*" }]
  })
}
""",
        """
resource "aws_ecr_repository_policy" "e" {
  repository = "app"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = "*", Action = "ecr:BatchGetImage" }]
  })
}
""",
    ],
)
def test_d441_flags_public_serverless_and_resource_policies(tmp_path, source):
    findings, coverage, errors = _scan(tmp_path, source)
    assert errors == []
    d441 = [f for f in findings if f["rule_id"] == "SKY-D441"]
    assert len(d441) == 1
    assert any(c["status"] == "unsafe" for c in _checks_for(coverage, "SKY-D441"))


def test_d441_safe_and_conditioned_twins(tmp_path):
    source = """
resource "aws_lambda_function_url" "iam_url" {
  function_name      = "fn"
  authorization_type = "AWS_IAM"
}
resource "aws_lambda_permission" "apigw" {
  action        = "lambda:InvokeFunction"
  function_name = "fn"
  principal     = "apigateway.amazonaws.com"
}
resource "aws_lambda_permission" "org_scoped" {
  action           = "lambda:InvokeFunction"
  function_name    = "fn"
  principal        = "*"
  principal_org_id = "o-abc1234567"
}
resource "aws_kms_key" "default_policy" {
  description = "uses account default key policy"
}
resource "aws_sns_topic_policy" "conditioned" {
  arn = "arn:aws:sns:us-east-1:123456789012:t"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "sns:Publish"
      Resource  = "arn:aws:sns:us-east-1:123456789012:t"
      Condition = { StringEquals = { "aws:SourceAccount" = "123456789012" } }
    }]
  })
}
"""
    findings, coverage, errors = _scan(tmp_path, source)
    assert errors == []
    assert [f for f in findings if f["rule_id"] == "SKY-D441"] == []
    statuses = {c["resource"]: c["status"] for c in _checks_for(coverage, "SKY-D441")}
    assert statuses["aws_lambda_function_url.iam_url"] == "safe"
    assert statuses["aws_lambda_permission.apigw"] == "safe"
    assert statuses["aws_lambda_permission.org_scoped"] == "safe"
    assert statuses["aws_kms_key.default_policy"] == "safe"
    assert statuses["aws_sns_topic_policy.conditioned"] == "unknown"


# ---------------------------------------------------------------------------
# SKY-D442: EKS public endpoint without CIDR restriction
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "vpc_body,expected",
    [
        ('subnet_ids = ["s-1"]\nendpoint_public_access = true', "unsafe"),
        ('subnet_ids = ["s-1"]\nendpoint_public_access = true\npublic_access_cidrs = ["0.0.0.0/0"]', "unsafe"),
        ('subnet_ids = ["s-1"]\nendpoint_public_access = true\npublic_access_cidrs = ["0.0.0.0/1", "128.0.0.0/1"]', "unsafe"),
        ('subnet_ids = ["s-1"]\npublic_access_cidrs = ["::/0"]', "unsafe"),
        ('subnet_ids = ["s-1"]\nendpoint_public_access = false\npublic_access_cidrs = ["0.0.0.0/0"]', "safe"),
        ('subnet_ids = ["s-1"]\nendpoint_public_access = true\npublic_access_cidrs = ["203.0.113.0/24"]', "safe"),
        ('subnet_ids = ["s-1"]', "unknown"),
        ('subnet_ids = ["s-1"]\nendpoint_public_access = var.pub', "unknown"),
    ],
)
def test_d442_eks_public_endpoint_matrix(tmp_path, vpc_body, expected):
    source = f"""
resource "aws_eks_cluster" "c" {{
  name     = "c"
  role_arn = "arn:aws:iam::123456789012:role/eks"
  vpc_config {{
    {vpc_body}
  }}
}}
"""
    findings, coverage, errors = _scan(tmp_path, source)
    assert errors == []
    [check] = _checks_for(coverage, "SKY-D442")
    assert check["status"] == expected
    assert len([f for f in findings if f["rule_id"] == "SKY-D442"]) == int(
        expected == "unsafe"
    )


def test_d442_tf_json_single_object_vpc_config(tmp_path):
    doc = {
        "resource": {
            "aws_eks_cluster": {
                "prod": {
                    "name": "prod",
                    "role_arn": "arn:aws:iam::123456789012:role/eks",
                    "vpc_config": {
                        "subnet_ids": ["subnet-1"],
                        "endpoint_public_access": True,
                    },
                }
            }
        }
    }
    findings, coverage, errors = _scan(
        tmp_path, json.dumps(doc), filename="main.tf.json"
    )
    assert errors == []
    assert [f["rule_id"] for f in findings] == ["SKY-D442"]


# ---------------------------------------------------------------------------
# SKY-D443: ECS task definition privileged / host PID / hostPath / secrets
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "source",
    [
        """
resource "aws_ecs_task_definition" "t" {
  family   = "t"
  pid_mode = "host"
  container_definitions = file("task.json")
}
""",
        """
resource "aws_ecs_task_definition" "t" {
  family = "t"
  container_definitions = jsonencode([{
    name       = "app"
    image      = "app:1"
    privileged = true
  }])
}
""",
        """
resource "aws_ecs_task_definition" "t" {
  family = "t"
  container_definitions = jsonencode([{
    name  = "app"
    image = "app:1"
    linuxParameters = { capabilities = { add = ["SYS_ADMIN"] } }
  }])
}
""",
        """
resource "aws_ecs_task_definition" "t" {
  family = "t"
  volume {
    name      = "sock"
    host_path = "/var/run//docker.sock"
  }
  container_definitions = jsonencode([{
    name        = "app"
    image       = "app:1"
    mountPoints = [{ sourceVolume = "sock", containerPath = "/var/run/docker.sock" }]
  }])
}
""",
        """
resource "aws_ecs_task_definition" "t" {
  family = "t"
  container_definitions = jsonencode([{
    name  = "app"
    image = "app:1"
    environment = [{ name = "STRIPE_API_KEY", value = "sk_live_999999999999" }]
  }])
}
""",
    ],
)
def test_d443_flags_ecs_breakout_and_plaintext_secrets(tmp_path, source):
    findings, coverage, errors = _scan(tmp_path, source)
    assert errors == []
    assert [f["rule_id"] for f in findings if f["rule_id"] == "SKY-D443"] == ["SKY-D443"]


def test_d443_safe_and_unknown_twins(tmp_path):
    source = """
resource "aws_ecs_task_definition" "safe_task" {
  family = "safe"
  volume {
    name      = "unmounted_sock"
    host_path = "/var/run/docker.sock"
  }
  container_definitions = jsonencode([{
    name       = "app"
    image      = "app:1"
    privileged = false
    environment = [
      { name = "DB_PASSWORD_ARN", value = "arn:aws:secretsmanager:us-east-1:123456789012:secret:db" },
      { name = "API_KEY", value = "changeme" },
      { name = "APP_ENV", value = "production" }
    ]
    secrets = [
      { name = "DB_PASSWORD", valueFrom = "arn:aws:secretsmanager:us-east-1:123456789012:secret:db" }
    ]
  }])
}

resource "aws_ecs_task_definition" "unknown_secret" {
  family = "unk"
  container_definitions = jsonencode([{
    name        = "app"
    image       = "app:1"
    environment = [{ name = "DB_PASSWORD", value = var.db_password }]
  }])
}
"""
    findings, coverage, errors = _scan(tmp_path, source)
    assert errors == []
    assert [f for f in findings if f["rule_id"] == "SKY-D443"] == []
    statuses = {c["resource"]: c["status"] for c in _checks_for(coverage, "SKY-D443")}
    assert statuses["aws_ecs_task_definition.safe_task"] == "safe"
    assert statuses["aws_ecs_task_definition.unknown_secret"] == "unknown"


def test_count_zero_and_non_aws_provider_are_respected_across_all_new_rules(tmp_path):
    source = """
terraform {
  required_providers {
    aws = { source = "example/custom-aws" }
  }
}
resource "aws_iam_policy" "custom" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}
resource "aws_lambda_function_url" "disabled" {
  count              = 0
  function_name      = "fn"
  authorization_type = "NONE"
}
"""
    findings, coverage, errors = _scan(tmp_path, source)
    assert errors == []
    assert findings == []
    statuses = {c["resource"]: c["status"] for c in coverage["checks"]}
    assert statuses["aws_iam_policy.custom"] == "unknown"
    assert statuses["aws_lambda_function_url.disabled"] == "not_applicable"


def test_d438_split_policy_passrole_escalation_across_role_policies(tmp_path):
    source = """
resource "aws_iam_role" "worker" {
  name = "worker-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}
resource "aws_iam_role_policy" "pass" {
  role = aws_iam_role.worker.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "iam:PassRole", Resource = "*" }]
  })
}
resource "aws_iam_policy" "create_fn" {
  name = "create-fn"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "lambda:CreateFunction", Resource = "*" }]
  })
}
resource "aws_iam_role_policy_attachment" "attach_fn" {
  role       = aws_iam_role.worker.name
  policy_arn = aws_iam_policy.create_fn.arn
}
"""
    findings, coverage, errors = _scan(tmp_path, source)
    assert errors == []
    d438 = [f for f in findings if f["rule_id"] == "SKY-D438"]
    assert len(d438) == 1
    assert d438[0]["resource"] == "aws_iam_role.worker"


def test_d438_split_passrole_on_different_roles_is_safe(tmp_path):
    source = """
resource "aws_iam_role" "role_a" {
  name = "role-a"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}
resource "aws_iam_role" "role_b" {
  name = "role-b"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}
resource "aws_iam_role_policy" "pass_a" {
  role = aws_iam_role.role_a.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "iam:PassRole", Resource = "*" }]
  })
}
resource "aws_iam_role_policy" "fn_b" {
  role = aws_iam_role.role_b.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "lambda:CreateFunction", Resource = "*" }]
  })
}
"""
    findings, _, errors = _scan(tmp_path, source)
    assert errors == []
    assert [f for f in findings if f["rule_id"] == "SKY-D438"] == []


def test_d439_reversed_null_guard_case_variants_and_mixed_principals(tmp_path):
    source = """
resource "aws_iam_role" "reversed_null" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
      Condition = {
        "ForAllValues:StringEquals" = {
          "Token.Actions.GitHubUserContent.com:Sub" = "repo:acme/app:ref:refs/heads/main"
        }
        Null = {
          "token.actions.githubusercontent.com:sub" = true
        }
      }
    }]
  })
}
resource "aws_iam_role" "mixed_star_and_inline_admin" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = ["123456789012", "*"] }
      Action    = "sts:AssumeRole"
    }]
  })
  inline_policy {
    name = "wide"
    policy = jsonencode({
      Version = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "*", Resource = ["arn:aws:s3:::a/*", "*"] }]
    })
  }
}
"""
    findings, _, errors = _scan(tmp_path, source)
    assert errors == []
    by_resource = {(f["resource"], f["rule_id"]) for f in findings}
    assert ("aws_iam_role.reversed_null", "SKY-D439") in by_resource
    assert ("aws_iam_role.mixed_star_and_inline_admin", "SKY-D439") in by_resource
    assert ("aws_iam_role.mixed_star_and_inline_admin", "SKY-D438") in by_resource


def test_d443_host_path_traversal_caught_and_normal_data_volume_safe(tmp_path):
    source = """
resource "aws_ecs_task_definition" "trav" {
  family = "trav"
  volume {
    name      = "etc_sneak"
    host_path = "/app/../etc/shadow"
  }
  container_definitions = jsonencode([{
    name        = "app"
    image       = "app:1"
    mountPoints = [{ sourceVolume = "etc_sneak", containerPath = "/mnt" }]
  }])
}
resource "aws_ecs_task_definition" "safe_vol" {
  family = "safe"
  volume {
    name      = "uploads"
    host_path = "/data/uploads"
  }
  container_definitions = jsonencode([{
    name        = "app"
    image       = "app:1"
    mountPoints = [{ sourceVolume = "uploads", containerPath = "/uploads" }]
  }])
}
"""
    findings, coverage, errors = _scan(tmp_path, source)
    assert errors == []
    assert [f["resource"] for f in findings if f["rule_id"] == "SKY-D443"] == [
        "aws_ecs_task_definition.trav"
    ]
    statuses = {c["resource"]: c["status"] for c in _checks_for(coverage, "SKY-D443")}
    assert statuses["aws_ecs_task_definition.safe_vol"] == "safe"


def test_empty_condition_map_and_misapplied_or_ifexists_passrole_condition(tmp_path):
    source = """
resource "aws_iam_policy" "empty_cond_op" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "*"
      Resource  = "*"
      Condition = { StringEquals = {} }
    }]
  })
}
resource "aws_sqs_queue_policy" "empty_cond_sqs" {
  queue_url = "https://sqs.us-east-1.amazonaws.com/123456789012/q"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "sqs:SendMessage"
      Resource  = "*"
      Condition = { StringEquals = {} }
    }]
  })
}
resource "aws_iam_policy" "star_with_passed_to_service" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "*"
      Resource  = "*"
      Condition = { StringEquals = { "iam:PassedToService" = "lambda.amazonaws.com" } }
    }]
  })
}
resource "aws_iam_policy" "passrole_ifexists_unbounded" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "iam:PassRole"
      Resource  = "*"
      Condition = { StringEqualsIfExists = { "iam:PassedToService" = "lambda.amazonaws.com" } }
    }]
  })
}
resource "aws_iam_policy" "passrole_strictly_bounded" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "iam:PassRole"
      Resource  = "*"
      Condition = { StringEquals = { "iam:PassedToService" = "lambda.amazonaws.com" } }
    }]
  })
}
"""
    findings, coverage, errors = _scan(tmp_path, source)
    assert errors == []
    flagged = {(f["resource"], f["rule_id"]) for f in findings}
    assert ("aws_iam_policy.empty_cond_op", "SKY-D438") in flagged
    assert ("aws_sqs_queue_policy.empty_cond_sqs", "SKY-D441") in flagged
    d438_statuses = {c["resource"]: c["status"] for c in _checks_for(coverage, "SKY-D438")}
    assert d438_statuses["aws_iam_policy.star_with_passed_to_service"] == "unknown"
    assert d438_statuses["aws_iam_policy.passrole_ifexists_unbounded"] == "unknown"
    assert d438_statuses["aws_iam_policy.passrole_strictly_bounded"] == "safe"


def test_d438_managed_policy_arns_split_passrole_caught(tmp_path):
    source = """
resource "aws_iam_policy" "pass" {
  name = "pass"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "iam:PassRole", Resource = "*" }]
  })
}
resource "aws_iam_policy" "fn" {
  name = "fn"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "lambda:CreateFunction", Resource = "*" }]
  })
}
resource "aws_iam_role" "runner" {
  name = "runner"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  managed_policy_arns = [aws_iam_policy.pass.arn, aws_iam_policy.fn.arn]
}
"""
    findings, _, errors = _scan(tmp_path, source)
    assert errors == []
    assert [(f["resource"], f["rule_id"]) for f in findings] == [
        ("aws_iam_role.runner", "SKY-D438")
    ]


def test_d439_non_wildcard_stringlike_and_d443_cap_prefix(tmp_path):
    source = """
resource "aws_iam_role" "gh_exact_like" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
      Condition = { StringLike = { "token.actions.githubusercontent.com:sub" = "repo:acme/app" } }
    }]
  })
}
resource "aws_iam_role" "gl_exact_like" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/gitlab.com" }
      Condition = { StringLike = { "gitlab.com:sub" = "project_path:acme/app" } }
    }]
  })
}
resource "aws_ecs_task_definition" "cap_prefix" {
  family = "cap-prefix"
  container_definitions = jsonencode([{
    name  = "app"
    image = "app:1"
    linuxParameters = { capabilities = { add = ["CAP_SYS_ADMIN"] } }
  }])
}
"""
    findings, coverage, errors = _scan(tmp_path, source)
    assert errors == []
    assert [(f["resource"], f["rule_id"]) for f in findings] == [
        ("aws_ecs_task_definition.cap_prefix", "SKY-D443")
    ]
    d439_statuses = {c["resource"]: c["status"] for c in _checks_for(coverage, "SKY-D439")}
    assert d439_statuses["aws_iam_role.gh_exact_like"] == "safe"
    assert d439_statuses["aws_iam_role.gl_exact_like"] == "safe"


def test_tf_json_parity_for_d438_d439_d441_d443(tmp_path):
    doc = {
        "resource": {
            "aws_iam_policy": {
                "wide": {
                    "policy": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {"Effect": "Allow", "Action": "*", "Resource": "*"}
                            ],
                        }
                    )
                }
            },
            "aws_iam_role": {
                "open_trust": {
                    "assume_role_policy": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": "*",
                                    "Action": "sts:AssumeRole",
                                }
                            ],
                        }
                    )
                }
            },
            "aws_lambda_function_url": {
                "open_url": {"function_name": "fn", "authorization_type": "NONE"}
            },
            "aws_ecs_task_definition": {
                "host_mount": {
                    "family": "app",
                    "volume": {"name": "sock", "host_path": "/var/run/docker.sock"},
                    "container_definitions": json.dumps(
                        [
                            {
                                "name": "app",
                                "image": "app:1",
                                "mountPoints": [
                                    {"sourceVolume": "sock", "containerPath": "/sock"}
                                ],
                            }
                        ]
                    ),
                }
            },
        }
    }
    findings, _, errors = _scan(tmp_path, json.dumps(doc), filename="main.tf.json")
    assert errors == []
    assert {f["rule_id"] for f in findings} == {
        "SKY-D438",
        "SKY-D439",
        "SKY-D441",
        "SKY-D443",
    }


def test_required_rules_fail_closed_for_unresolved_d439_d441_d442_d443(tmp_path):
    source = """
resource "aws_iam_role" "r" {
  assume_role_policy = var.trust
}
resource "aws_lambda_function_url" "u" {
  function_name      = "fn"
  authorization_type = var.auth_mode
}
resource "aws_eks_cluster" "e" {
  name     = "c"
  role_arn = "arn:aws:iam::123456789012:role/eks"
  vpc_config {
    subnet_ids             = ["s-1"]
    endpoint_public_access = var.pub
  }
}
resource "aws_ecs_task_definition" "t" {
  family                = "app"
  container_definitions = file("defs.json")
}
"""
    required = ["SKY-D439", "SKY-D441", "SKY-D442", "SKY-D443"]
    findings, _, errors = _scan(tmp_path, source, required_rules=required)
    assert findings == []
    assert {e["required_rule"] for e in errors} == set(required)


def test_redteam_account_star_arn_heredocs_repo_wildcard_anded_sub_and_ignorecase(tmp_path):
    source = """
resource "aws_iam_policy" "account_star" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "iam:AttachRolePolicy"
      Resource = "arn:aws:iam::123456789012:*"
    }]
  })
}
resource "aws_iam_policy" "heredoc_admin" {
  policy = <<-EOF
    {
      "Version": "2012-10-17",
      "Statement": [{
        "Effect": "Allow",
        "Action": "*",
        "Resource": "*"
      }]
    }
  EOF
}
resource "aws_iam_role" "repo_wildcard_bypass" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
      Condition = { StringLike = { "token.actions.githubusercontent.com:repository" = "acme/*" } }
    }]
  })
}
resource "aws_iam_role" "anded_sub_clauses_safe" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
      Condition = {
        StringLike   = { "token.actions.githubusercontent.com:sub" = "repo:acme/*" }
        StringEquals = { "token.actions.githubusercontent.com:sub" = "repo:acme/app:ref:refs/heads/main" }
      }
    }]
  })
}
resource "aws_iam_role" "ignorecase_single_repo_safe_d439" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
      Condition = { StringLikeIgnoreCase = { "token.actions.githubusercontent.com:sub" = "REPO:ACME/APP:*" } }
    }]
  })
}
resource "aws_ecs_task_definition" "heredoc_priv" {
  family = "app"
  container_definitions = <<DEFINITION
[
  { "name": "app", "image": "app:1", "privileged": true }
]
DEFINITION
}
"""
    findings, coverage, errors = _scan(tmp_path, source)
    assert errors == []
    flagged = {(f["resource"], f["rule_id"]) for f in findings}
    assert flagged == {
        ("aws_iam_policy.account_star", "SKY-D438"),
        ("aws_iam_policy.heredoc_admin", "SKY-D438"),
        ("aws_iam_role.repo_wildcard_bypass", "SKY-D439"),
        ("aws_ecs_task_definition.heredoc_priv", "SKY-D443"),
    }
    d439 = {c["resource"]: c["status"] for c in _checks_for(coverage, "SKY-D439")}
    assert d439["aws_iam_role.anded_sub_clauses_safe"] == "safe"
    assert d439["aws_iam_role.ignorecase_single_repo_safe_d439"] == "safe"


def test_cognito_aud_and_data_oidc_provider_and_count_zero_index_and_ghe_host(tmp_path):
    source = """
data "aws_iam_openid_connect_provider" "github" {
  url = "https://token.actions.githubusercontent.com"
}
data "aws_iam_openid_connect_provider" "ghe" {
  count = 1
  url   = "https://token.actions.acme.ghe.com"
}
data "aws_iam_policy_document" "ghe_bad" {
  count = 1
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [data.aws_iam_openid_connect_provider.ghe[0].arn]
    }
    condition {
      test     = "StringLike"
      variable = "token.actions.acme.ghe.com:sub"
      values   = ["repo:acme/*"]
    }
  }
}
resource "aws_iam_role" "data_oidc_unscoped" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = data.aws_iam_openid_connect_provider.github.arn }
      Condition = { StringEquals = { "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com" } }
    }]
  })
}
resource "aws_iam_role" "ghe_org_wide" {
  assume_role_policy = data.aws_iam_policy_document.ghe_bad[0].json
}
resource "aws_iam_role" "cognito_safe_pool_ref" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "cognito-identity.amazonaws.com" }
      Condition = {
        StringEquals = { "cognito-identity.amazonaws.com:aud" = aws_cognito_identity_pool.main.id }
      }
    }]
  })
}
resource "aws_iam_role" "cognito_missing_aud" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "cognito-identity.amazonaws.com" }
      Condition = {
        "ForAnyValue:StringLike" = { "cognito-identity.amazonaws.com:amr" = "authenticated" }
      }
    }]
  })
}
resource "aws_iam_role" "cognito_wildcard_aud" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "cognito-identity.amazonaws.com" }
      Condition = {
        StringLike = { "cognito-identity.amazonaws.com:aud" = "us-east-1:*" }
      }
    }]
  })
}
"""
    findings, coverage, errors = _scan(tmp_path, source)
    assert errors == []
    flagged = {f["resource"] for f in findings if f["rule_id"] == "SKY-D439"}
    assert flagged == {
        "aws_iam_role.data_oidc_unscoped",
        "aws_iam_role.ghe_org_wide",
        "aws_iam_role.cognito_missing_aud",
        "aws_iam_role.cognito_wildcard_aud",
    }
    d439 = {c["resource"]: c["status"] for c in _checks_for(coverage, "SKY-D439")}
    assert d439["aws_iam_role.cognito_safe_pool_ref"] == "safe"




