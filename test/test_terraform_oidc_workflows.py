"""Cross-layer GitHub Actions <-> Terraform AWS OIDC takeover tests (SKY-D440)."""

from __future__ import annotations

import json
import pytest

from skylos.analyzer import analyze
from skylos.rules.config.terraform.oidc_workflows import scan_github_terraform_oidc
from skylos.rules.config.terraform.scanner import scan_terraform


def _write(root, rel: str, content: str):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


_ROLE_LOCKED_MAIN = """
resource "aws_iam_openid_connect_provider" "github" {
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1"]
}
resource "aws_iam_role" "deploy" {
  name = "github-deploy"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = "repo:acme/app:ref:refs/heads/main"
        }
      }
    }]
  })
}
resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.deploy.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
"""

_ROLE_SINGLE_REPO_WILDCARD = """
data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = ["arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:acme/app:*"]
    }
  }
}
resource "aws_iam_role" "deploy" {
  name               = "github-deploy"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}
"""

_ROLE_LOCKED_ENV_PROD = """
resource "aws_iam_role" "deploy" {
  name = "github-deploy"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = "repo:acme/app:environment:production"
        }
      }
    }]
  })
}
"""


def test_pull_request_target_bypasses_main_branch_oidc_lock(tmp_path):
    _write(tmp_path, "infra/iam.tf", _ROLE_LOCKED_MAIN)
    wf = _write(
        tmp_path,
        ".github/workflows/pr.yml",
        """
name: PR Target
on: pull_request_target
permissions:
  id-token: write
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy
          aws-region: us-east-1
""",
    )
    findings = scan_github_terraform_oidc(tmp_path)
    assert len(findings) == 1
    f = findings[0]
    assert f["rule_id"] == "SKY-D440"
    assert f["file"] == str(wf.resolve())
    meta = f["metadata"]["cross_layer"]
    assert meta["attack_kind"] == "pull_request_target_oidc_bypass"
    assert meta["link_kind"] == "exact_role_name"
    assert meta["role_resource"] == "aws_iam_role.deploy"
    assert "arn:aws:iam::aws:policy/AdministratorAccess" in meta["attached_policies"]


def test_ref_main_if_gate_does_not_protect_pull_request_target(tmp_path):
    _write(tmp_path, "infra/iam.tf", _ROLE_LOCKED_MAIN)
    _write(
        tmp_path,
        ".github/workflows/pr.yml",
        """
name: Bogus Ref Gate
on: pull_request_target
permissions:
  id-token: write
jobs:
  deploy:
    if: github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::${{ secrets.AWS_ACCOUNT_ID }}:role/github-deploy
""",
    )
    findings = scan_github_terraform_oidc(tmp_path)
    assert len(findings) == 1
    assert findings[0]["metadata"]["cross_layer"]["attack_kind"] == "pull_request_target_oidc_bypass"


def test_normal_pull_request_with_main_only_oidc_lock_is_safe(tmp_path):
    _write(tmp_path, "infra/iam.tf", _ROLE_LOCKED_MAIN)
    _write(
        tmp_path,
        ".github/workflows/ci.yml",
        """
name: CI
on: pull_request
permissions:
  id-token: write
jobs:
  plan:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy
""",
    )
    assert scan_github_terraform_oidc(tmp_path) == []


def test_pull_request_with_single_repo_wildcard_is_caught_cross_layer_only(tmp_path):
    _write(tmp_path, "infra/iam.tf", _ROLE_SINGLE_REPO_WILDCARD)
    _write(
        tmp_path,
        ".github/workflows/pr.yml",
        """
name: PR
on: pull_request
permissions:
  id-token: write
jobs:
  plan:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy
""",
    )
    findings = scan_terraform(tmp_path)
    rule_ids = [f["rule_id"] for f in findings]
    assert "SKY-D439" not in rule_ids
    assert rule_ids == ["SKY-D440"]
    assert findings[0]["metadata"]["cross_layer"]["attack_kind"] == "pull_request_oidc_assumption"


def test_env_indirection_and_unique_role_secret_linking_and_ambiguity_safety(tmp_path):
    # Case 1: env indirection
    sub1 = tmp_path / "env_link"
    _write(sub1, "infra/iam.tf", _ROLE_SINGLE_REPO_WILDCARD)
    _write(
        sub1,
        ".github/workflows/push.yml",
        """
name: Push Any Branch
on: push
env:
  ROLE_ARN: arn:aws:iam::123456789012:role/github-deploy
permissions:
  id-token: write
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: ${{ env.ROLE_ARN }}
""",
    )
    f1 = scan_github_terraform_oidc(sub1)
    assert len(f1) == 1
    assert f1[0]["metadata"]["cross_layer"]["attack_kind"] == "unrestricted_branch_oidc_assumption"

    # Case 2: unique single OIDC role with secret ARN
    sub2 = tmp_path / "unique_secret"
    _write(sub2, "infra/iam.tf", _ROLE_SINGLE_REPO_WILDCARD)
    _write(
        sub2,
        ".github/workflows/dispatch.yml",
        """
name: Manual
on: workflow_dispatch
permissions:
  id-token: write
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: ${{ secrets.AWS_ROLE_ARN }}
""",
    )
    f2 = scan_github_terraform_oidc(sub2)
    assert len(f2) == 1
    assert f2[0]["metadata"]["cross_layer"]["link_kind"] == "unique_repo_oidc_role"

    # Case 3: TWO OIDC roles + secret ARN -> MUST NOT GUESS!
    sub3 = tmp_path / "ambiguous_secret"
    _write(
        sub3,
        "infra/iam.tf",
        _ROLE_SINGLE_REPO_WILDCARD
        + """
resource "aws_iam_role" "second" {
  name = "github-second"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}
""",
    )
    _write(
        sub3,
        ".github/workflows/dispatch.yml",
        """
name: Manual
on: workflow_dispatch
permissions:
  id-token: write
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: ${{ secrets.AWS_ROLE_ARN }}
""",
    )
    assert scan_github_terraform_oidc(sub3) == []


@pytest.mark.parametrize(
    "workflow,tf_source",
    [
        # Push restricted to main + main lock
        (
            """
name: Deploy
on:
  push:
    branches: [main]
permissions:
  id-token: write
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy
""",
            _ROLE_LOCKED_MAIN,
        ),
        # push+pull_request gated to refs/heads/main (valid for normal PR/push!)
        (
            """
name: CI
on: [push, pull_request]
permissions:
  id-token: write
jobs:
  deploy:
    if: github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy
""",
            _ROLE_SINGLE_REPO_WILDCARD,
        ),
        # pull_request_target with same-repo gate
        (
            """
name: Same Repo PR
on: pull_request_target
permissions:
  id-token: write
jobs:
  deploy:
    if: github.event.pull_request.head.repo.full_name == github.repository
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy
""",
            _ROLE_LOCKED_MAIN,
        ),
        # pull_request_target with environment AND Terraform environment-only lock
        (
            """
name: Env Locked
on: pull_request_target
permissions:
  id-token: write
jobs:
  deploy:
    environment: production
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy
""",
            _ROLE_LOCKED_ENV_PROD,
        ),
        # Missing id-token: write permission
        (
            """
name: No OIDC
on: pull_request_target
permissions:
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy
""",
            _ROLE_LOCKED_MAIN,
        ),
    ],
)
def test_d440_safe_twins_produce_zero_findings(tmp_path, workflow, tf_source):
    _write(tmp_path, "infra/iam.tf", tf_source)
    _write(tmp_path, ".github/workflows/w.yml", workflow)
    assert scan_github_terraform_oidc(tmp_path) == []


def test_d440_or_bypass_in_if_condition_is_still_caught(tmp_path):
    _write(tmp_path, "infra/iam.tf", _ROLE_LOCKED_MAIN)
    _write(
        tmp_path,
        ".github/workflows/pr.yml",
        """
name: Or Bypass
on: pull_request_target
permissions:
  id-token: write
jobs:
  deploy:
    if: github.event.pull_request.head.repo.full_name == github.repository || true
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy
""",
    )
    findings = scan_github_terraform_oidc(tmp_path)
    assert len(findings) == 1


def test_d440_diff_mode_fires_when_either_workflow_or_terraform_changed(tmp_path):
    _write(tmp_path, "infra/iam.tf", _ROLE_LOCKED_MAIN)
    _write(
        tmp_path,
        ".github/workflows/pr.yml",
        """
name: PR Target
on: pull_request_target
permissions:
  id-token: write
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy
""",
    )
    assert len(scan_github_terraform_oidc(tmp_path, changed_files={".github/workflows/pr.yml"})) == 1
    assert len(scan_github_terraform_oidc(tmp_path, changed_files={"infra/iam.tf"})) == 1
    assert scan_github_terraform_oidc(tmp_path, changed_files={"README.md"}) == []


def test_end_to_end_analyze_surfaces_all_new_terraform_rules(tmp_path):
    _write(tmp_path, "infra/iam.tf", _ROLE_LOCKED_MAIN)
    _write(
        tmp_path,
        ".github/workflows/pr.yml",
        """
name: PR Target
on: pull_request_target
permissions:
  id-token: write
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy
""",
    )
    _write(
        tmp_path,
        "infra/extras.tf",
        """
resource "aws_iam_policy" "wide" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}
resource "aws_lambda_function_url" "open" {
  function_name      = "fn"
  authorization_type = "NONE"
}
resource "aws_eks_cluster" "open_eks" {
  name     = "c"
  role_arn = "arn:aws:iam::123456789012:role/eks"
  vpc_config {
    subnet_ids             = ["subnet-1"]
    endpoint_public_access = true
  }
}
resource "aws_ecs_task_definition" "priv" {
  family = "app"
  container_definitions = jsonencode([{
    name       = "app"
    image      = "app:1"
    privileged = true
  }])
}
""",
    )
    report = json.loads(analyze(str(tmp_path), enable_danger=True, grep_verify=False))
    danger_ids = {item["rule_id"] for item in report.get("danger", [])}
    assert {"SKY-D438", "SKY-D440", "SKY-D441", "SKY-D442", "SKY-D443"} <= danger_ids


def test_d440_name_prefix_issue_comment_permissions_override_and_symlinks(tmp_path):
    # Role with name_prefix instead of exact name
    role_prefix = """
resource "aws_iam_role" "prefixed" {
  name_prefix = "ci-deploy-"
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
"""
    _write(tmp_path, "infra/iam.tf", role_prefix)
    # 1. issue_comment without actor gate + workflow write-all -> FLAGGED
    _write(
        tmp_path,
        ".github/workflows/comment.yml",
        """
name: Comment Bot
on: issue_comment
permissions: write-all
jobs:
  unsafe_job:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/ci-deploy-prod
  safe_overridden_perms:
    permissions:
      contents: read
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/ci-deploy-prod
  safe_actor_gated:
    if: github.event.comment.author_association == 'OWNER'
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/ci-deploy-prod
""",
    )
    # 2. Tag-only push workflow -> SAFE
    _write(
        tmp_path,
        ".github/workflows/release.yml",
        """
name: Release
on:
  push:
    tags: ["v*"]
permissions:
  id-token: write
jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/ci-deploy-prod
""",
    )
    # 3. Symlinked workflow pointing outside repo -> safely ignored
    outside = tmp_path.parent / "outside_wf.yml"
    outside.write_text("name: X\non: pull_request_target\n", encoding="utf-8")
    (tmp_path / ".github/workflows/symlinked.yml").symlink_to(outside)

    findings = scan_github_terraform_oidc(tmp_path)
    assert len(findings) == 1
    meta = findings[0]["metadata"]["cross_layer"]
    assert meta["job_id"] == "unsafe_job"
    assert meta["link_kind"] == "role_name_prefix"
    assert meta["role_resource"] == "aws_iam_role.prefixed"


def test_d440_conjunctive_job_and_step_if_and_environment_and_dispatch_gates(tmp_path):
    _write(tmp_path, "infra/main_lock.tf", _ROLE_LOCKED_MAIN)
    # 1. job.if allows PR target OR push, but step.if strictly restricts to push -> SAFE
    # 2. job.if allows PR target OR push with no step.if -> FLAGGED
    # 3. pull_request_target with environment: staging against exact :ref:refs/heads/main -> SAFE
    _write(
        tmp_path,
        ".github/workflows/combo.yml",
        """
name: Combo
on:
  pull_request_target:
  push:
    branches: [main]
permissions:
  id-token: write
jobs:
  safe_step_gated:
    if: github.event_name == 'pull_request_target' || github.event_name == 'push'
    runs-on: ubuntu-latest
    steps:
      - if: github.event_name == 'push'
        uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy
  unsafe_no_step_gate:
    if: github.event_name == 'pull_request_target' || github.event_name == 'push'
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy
  safe_env_mismatch_vs_ref_lock:
    environment:
      name: staging
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy
""",
    )
    findings = scan_github_terraform_oidc(tmp_path)
    assert [f["metadata"]["cross_layer"]["job_id"] for f in findings] == [
        "unsafe_no_step_gate"
    ]


def test_d440_sha_pin_role_path_dispatch_ref_gate_and_ambiguous_or_malformed_yaml(tmp_path):
    _write(tmp_path, "infra/iam.tf", _ROLE_SINGLE_REPO_WILDCARD)
    # 1. 40-char commit SHA + IAM role path + preview env vs wildcard sub -> CAUGHT
    _write(
        tmp_path,
        ".github/workflows/preview.yml",
        """
name: Preview Workflow
on: pull_request_target
permissions:
  id-token: write
jobs:
  preview:
    environment: preview
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@e3dd6a429d7300a6a4c196c26e071d4db1c3be66
        with:
          role-to-assume: arn:aws:iam::123456789012:role/ci/platform/github-deploy
""",
    )
    # 2. workflow_dispatch gated to refs/heads/main -> SAFE
    _write(
        tmp_path,
        ".github/workflows/dispatch_main.yml",
        """
name: Safe Dispatch
on: workflow_dispatch
permissions:
  id-token: write
jobs:
  release:
    if: github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy
""",
    )
    # 3. Ambiguous YAML (merge key / duplicate keys rejected by GitHub Actions) -> fail-closed skip
    _write(
        tmp_path,
        ".github/workflows/ambiguous.yml",
        """
name: Ambiguous
on: pull_request_target
permissions:
  id-token: write
x-aws: &aws_step
  uses: aws-actions/configure-aws-credentials@v4
  with:
    role-to-assume: arn:aws:iam::123456789012:role/github-deploy
jobs:
  merged:
    runs-on: ubuntu-latest
    steps:
      - <<: *aws_step
""",
    )
    # 4. Malformed YAML file -> safely skipped without crashing
    _write(tmp_path, ".github/workflows/broken.yml", "on: [unclosed\njobs:\n  : bad\n")

    findings = scan_github_terraform_oidc(tmp_path)
    assert len(findings) == 1
    assert findings[0]["metadata"]["cross_layer"]["job_id"] == "preview"


def test_realistic_multi_file_aws_monorepo_stress_zero_fp_zero_fn(tmp_path):
    """End-to-end realistic repo with mixed safe and unsafe Terraform + GHA files."""
    _write(
        tmp_path,
        "infra/oidc.tf",
        """
resource "aws_iam_openid_connect_provider" "github" {
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1"]
}
resource "aws_iam_role" "prod_deploy" {
  name = "prod-deploy-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = "repo:acme/platform:environment:production"
        }
      }
    }]
  })
}
resource "aws_iam_role" "pr_preview" {
  name = "pr-preview-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
      Condition = {
        StringEquals = { "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com" }
        StringLike   = { "token.actions.githubusercontent.com:sub" = "repo:acme/platform:*" }
      }
    }]
  })
}
resource "aws_iam_role" "org_wide_bad" {
  name = "org-wide-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
      Condition = {
        StringLike = { "token.actions.githubusercontent.com:sub" = "repo:acme/*" }
      }
    }]
  })
}
""",
    )
    _write(
        tmp_path,
        "infra/iam.tf",
        """
data "aws_iam_policy_document" "safe_s3" {
  statement {
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = ["arn:aws:s3:::acme-artifacts/*"]
  }
}
resource "aws_iam_policy" "safe_s3" {
  name   = "safe-s3"
  policy = data.aws_iam_policy_document.safe_s3.json
}
resource "aws_iam_policy" "escalate" {
  name = "bad-escalate"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "iam:AttachRolePolicy"
      Resource = "arn:aws:iam::123456789012:role/*"
    }]
  })
}
""",
    )
    _write(
        tmp_path,
        "infra/compute.tf",
        """
resource "aws_eks_cluster" "safe_eks" {
  name     = "safe-eks"
  role_arn = "arn:aws:iam::123456789012:role/eks"
  vpc_config {
    subnet_ids              = ["subnet-1"]
    endpoint_private_access = true
    endpoint_public_access  = false
  }
}
resource "aws_eks_cluster" "public_eks" {
  name     = "public-eks"
  role_arn = "arn:aws:iam::123456789012:role/eks"
  vpc_config {
    subnet_ids             = ["subnet-1"]
    endpoint_public_access = true
    public_access_cidrs    = ["10.0.0.0/8", "::/0"]
  }
}
resource "aws_ecs_task_definition" "safe_ecs" {
  family = "safe-api"
  container_definitions = jsonencode([{
    name       = "api"
    image      = "123456789012.dkr.ecr.us-east-1.amazonaws.com/api:1.0"
    privileged = false
    secrets    = [{ name = "JWT_SECRET", valueFrom = "arn:aws:secretsmanager:us-east-1:123456789012:secret:jwt" }]
  }])
}
resource "aws_ecs_task_definition" "bad_ecs" {
  family = "bad-worker"
  container_definitions = jsonencode([{
    name        = "worker"
    image       = "worker:1"
    environment = [{ name = "JWT_SECRET", value = "super-real-prod-secret-99" }]
  }])
}
resource "aws_lambda_function_url" "safe_fn" {
  function_name      = "internal-api"
  authorization_type = "AWS_IAM"
}
resource "aws_lambda_function_url" "public_fn" {
  function_name      = "public-hook"
  authorization_type = "NONE"
}
""",
    )
    _write(
        tmp_path,
        ".github/workflows/prod.yml",
        """
name: Prod Deploy
on:
  push:
    branches: [main]
permissions:
  id-token: write
  contents: read
jobs:
  deploy:
    environment: production
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/prod-deploy-role
""",
    )
    _write(
        tmp_path,
        ".github/workflows/pr.yml",
        """
name: PR Preview
on: pull_request
permissions:
  id-token: write
  contents: read
jobs:
  preview:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/pr-preview-role
""",
    )
    report = json.loads(analyze(str(tmp_path), enable_danger=True, grep_verify=False))
    terraform_findings = [
        (item["rule_id"], item.get("resource") or item.get("name"))
        for item in report.get("danger", [])
        if item.get("rule_id", "").startswith("SKY-D43")
        or item.get("rule_id", "").startswith("SKY-D44")
    ]
    assert sorted(terraform_findings) == sorted(
        [
            ("SKY-D438", "aws_iam_policy.escalate"),
            ("SKY-D439", "aws_iam_role.org_wide_bad"),
            ("SKY-D440", "preview->aws_iam_role.pr_preview"),
            ("SKY-D441", "aws_lambda_function_url.public_fn"),
            ("SKY-D442", "aws_eks_cluster.public_eks"),
            ("SKY-D443", "aws_ecs_task_definition.bad_ecs"),
        ]
    )


def test_d440_ast_if_prover_real_world_gates_and_adversarial_bypasses(tmp_path):
    _write(
        tmp_path,
        "infra/iam.tf",
        _ROLE_LOCKED_MAIN
        + """
resource "aws_iam_role" "repo_wild" {
  name = "repo-wild-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
      Condition = { StringLike = { "token.actions.githubusercontent.com:repository" = "acme/*" } }
    }]
  })
}
resource "aws_iam_role" "anded_env" {
  name = "anded-env-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
      Condition = {
        StringLike   = { "token.actions.githubusercontent.com:sub" = "repo:acme/app:*" }
        StringEquals = { "token.actions.githubusercontent.com:sub" = "repo:acme/app:environment:production" }
      }
    }]
  })
}
""",
    )
    _write(
        tmp_path,
        ".github/workflows/gates.yml",
        """
name: Gates
on:
  issue_comment:
  pull_request_target:
  workflow_dispatch:
permissions:
  id-token: write
jobs:
  # SAFE: standard multi-association maintainer OR gate
  safe_maintainer_or:
    if: github.event_name == 'issue_comment' && (github.event.comment.author_association == 'OWNER' || github.event.comment.author_association == 'MEMBER' || github.event.comment.author_association == 'COLLABORATOR')
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy

  # SAFE: contains(fromJSON(...), author_association) with trusted values only
  safe_contains_trusted:
    if: github.event_name == 'issue_comment' && contains(fromJSON('["OWNER","MEMBER"]'), github.event.comment.author_association)
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy

  # SAFE: disabled job via YAML boolean if: false
  safe_disabled_job:
    if: false
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy

  # SAFE: De Morgan negation excluding both untrusted events
  safe_negated_events:
    if: "!(github.event_name == 'pull_request_target' || github.event_name == 'issue_comment') && (github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/heads/release/'))"
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/repo-wild-role

  # SAFE: AND-ed Terraform sub condition locked to production environment
  safe_anded_tf_env:
    environment: production
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/anded-env-role

  # UNSAFE: fake author_association == 'NONE' must NOT suppress
  unsafe_fake_assoc_none:
    if: github.event_name == 'issue_comment' && github.event.comment.author_association == 'NONE'
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy

  # UNSAFE: negated author_association != 'OWNER' lets outsiders in!
  unsafe_negated_assoc:
    if: github.event_name == 'issue_comment' && github.event.comment.author_association != 'OWNER'
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy

  # UNSAFE: contains(fromJSON(...)) poisoned with NONE
  unsafe_contains_poisoned:
    if: github.event_name == 'issue_comment' && contains(fromJSON('["OWNER","NONE"]'), github.event.comment.author_association)
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy

  # UNSAFE: interpolated ${{ }} && ${{ }} string is ALWAYS TRUTHY in GitHub Actions!
  unsafe_interpolated_always_true:
    if: ${{ github.event_name == 'push' }} && ${{ github.actor == 'alice' }}
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy

  # UNSAFE: workflow assuming role with StringLike repository = "acme/*"
  unsafe_repo_wildcard_role:
    if: github.event_name == 'pull_request_target'
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/repo-wild-role
""",
    )
    findings = scan_github_terraform_oidc(tmp_path)
    flagged_jobs = sorted(f["metadata"]["cross_layer"]["job_id"] for f in findings)
    assert flagged_jobs == [
        "unsafe_contains_poisoned",
        "unsafe_fake_assoc_none",
        "unsafe_interpolated_always_true",
        "unsafe_negated_assoc",
        "unsafe_repo_wildcard_role",
    ]



