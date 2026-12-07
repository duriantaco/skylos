"""Gitea and Forgejo workflows get the two pinning rules and nothing else.

Both forges run GitHub-style ``uses:``, ``container:`` and ``services:``
from ``.gitea/workflows`` and ``.forgejo/workflows`` and download actions by
tag, so a moved tag changes what runs. Permissions, triggers and token rules
describe GitHub itself and must stay silent on these files.
"""

import os
import subprocess

from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.rules.config import scan_config_files
from skylos.rules.config.cicd.github_actions import scan_github_actions

SHA1 = "0123456789abcdef0123456789abcdef01234567"
SHA256 = "0123456789abcdef" * 4
DIGEST = "sha256:" + "ab" * 32


def _write(root, relative, text):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    assert write_text_no_symlink(path, text.lstrip("\n"), encoding="utf-8")
    return path


def _found(root, **kwargs):
    return sorted(
        (item["rule_id"], item["line"], item["severity"], item["value"])
        for item in scan_github_actions(root, **kwargs)
    )


def _workflow(steps, *, job_extra=""):
    return (
        "name: ci\n"
        "on: push\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        f"{job_extra}"
        "    steps:\n" + "".join(f"      - {step}\n" for step in steps)
    )


def test_gitea_unpinned_actions_are_reported_at_each_step(tmp_path):
    _write(
        tmp_path,
        ".gitea/workflows/ci.yml",
        _workflow(
            [
                "uses: actions/checkout@v4",
                "uses: docker/build-push-action@v6",
                "uses: https://gitea.com/org/deploy-action@v1",
                "uses: self:owner/release-action@v2",
                "uses: some/action",
                "uses: actions/checkout@v4",
            ]
        ),
    )

    assert _found(tmp_path) == [
        ("SKY-D292", 7, "LOW", "actions/checkout@v4"),
        ("SKY-D292", 8, "HIGH", "docker/build-push-action@v6"),
        ("SKY-D292", 9, "HIGH", "https://gitea.com/org/deploy-action@v1"),
        ("SKY-D292", 10, "HIGH", "self:owner/release-action@v2"),
        ("SKY-D292", 11, "HIGH", "some/action"),
        ("SKY-D292", 12, "LOW", "actions/checkout@v4"),
    ]


def test_forge_owned_actions_are_low_and_listed(tmp_path):
    _write(
        tmp_path,
        ".forgejo/workflows/ci.yml",
        _workflow(
            [
                "uses: https://code.forgejo.org/actions/checkout@v4",
                "uses: https://data.forgejo.org/forgejo/upload-artifact@v4",
                "uses: https://github.com/actions/setup-go@v5",
                "uses: https://code.forgejo.org/someone/tool@v1",
            ]
        ),
    )

    findings = scan_github_actions(tmp_path)

    assert sorted((item["line"], item["severity"]) for item in findings) == [
        (7, "LOW"),
        (8, "LOW"),
        (9, "LOW"),
        (10, "HIGH"),
    ]
    assert {item["provider"] for item in findings} == {"forgejo_actions"}
    # GitHub runs none of these, so none is hidden as a GitHub-owned tag.
    assert not any("low_risk_context" in item for item in findings)


def test_commit_pins_local_and_builtin_actions_are_not_reported(tmp_path):
    _write(
        tmp_path,
        ".forgejo/workflows/ci.yml",
        _workflow(
            [
                f"uses: actions/checkout@{SHA1}",
                f"uses: https://code.forgejo.org/actions/checkout@{SHA256}",
                f"uses: https://github.com/vendor/tool@{SHA1.upper()}",
                "uses: ./.forgejo/actions/setup",
                "uses: ../shared/action",
                "uses: $/tools/action",
                "uses: builtin:checkout",
                "uses: vendor/tool@${{ env.TOOL_REF }}",
            ]
        ),
    )
    _write(
        tmp_path,
        ".gitea/workflows/call.yml",
        "on: push\n"
        "jobs:\n"
        "  local:\n"
        "    uses: ./.gitea/workflows/reusable.yml\n"
        "  pinned:\n"
        f"    uses: org/repo/.gitea/workflows/build.yml@{SHA1}\n",
    )

    assert _found(tmp_path) == []


def test_remote_reusable_workflow_at_a_tag_is_reported(tmp_path):
    _write(
        tmp_path,
        ".gitea/workflows/call.yml",
        "on: push\njobs:\n  build:\n    uses: org/repo/.gitea/workflows/build.yml@v1\n",
    )

    assert _found(tmp_path) == [
        ("SKY-D292", 4, "HIGH", "org/repo/.gitea/workflows/build.yml@v1")
    ]


def test_gitea_job_service_and_docker_action_images_need_digests(tmp_path):
    _write(
        tmp_path,
        ".gitea/workflows/ci.yml",
        _workflow(
            [
                "uses: docker://alpine:3.20",
                f"uses: docker://alpine:3.20@{DIGEST}",
                "run: docker run --rm app:ci",
            ],
            job_extra=(
                "    container:\n"
                "      image: node:20\n"
                "    services:\n"
                "      db:\n"
                "        image: postgres\n"
                f"      cache: redis:7@{DIGEST}\n"
            ),
        ),
    )

    assert _found(tmp_path) == [
        ("SKY-D296", 7, "MEDIUM", "node:20"),
        ("SKY-D296", 10, "HIGH", "postgres"),
        ("SKY-D296", 13, "MEDIUM", "alpine:3.20"),
    ]


def test_forgejo_lxc_templates_are_not_container_images(tmp_path):
    lxc_template = _workflow(
        ["run: make"], job_extra="    container:\n      image: debian:bookworm\n"
    )
    lxc_runner = _workflow(
        ["run: make"],
        job_extra="    container:\n      image: ghcr.io/org/ci:1\n",
    ).replace("runs-on: ubuntu-latest", "runs-on: [self-hosted, lxc]")
    docker_registry = _workflow(
        ["run: make"],
        job_extra="    container:\n      image: ghcr.io/org/ci:1\n",
    )
    _write(tmp_path, ".forgejo/workflows/lxc.yml", lxc_template)
    _write(tmp_path, ".forgejo/workflows/runner.yml", lxc_runner)
    _write(tmp_path, ".forgejo/workflows/docker.yml", docker_registry)

    assert [
        (item["file"].rsplit("/", 1)[-1], item["value"])
        for item in scan_github_actions(tmp_path)
    ] == [("docker.yml", "ghcr.io/org/ci:1")]


def test_dynamic_and_digest_pinned_images_are_not_reported(tmp_path):
    _write(
        tmp_path,
        ".gitea/workflows/ci.yml",
        _workflow(
            ["run: make"],
            job_extra=(
                "    container:\n"
                "      image: ${{ vars.CI_IMAGE }}\n"
                "    services:\n"
                f"      db: postgres:16@{DIGEST}\n"
            ),
        ),
    )

    assert _found(tmp_path) == []


_GITHUB_ONLY_RISKS = """
name: pr
on: pull_request_target
jobs:
  build:
    runs-on: self-hosted
    steps:
      - uses: actions/checkout@{sha}
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}
      - run: echo "${{{{ github.event.pull_request.title }}}}"
      - run: npm install
"""


def test_github_only_rules_stay_silent_on_gitea_and_forgejo(tmp_path):
    for folder in (".gitea", ".forgejo"):
        _write(
            tmp_path, f"{folder}/workflows/pr.yml", _GITHUB_ONLY_RISKS.format(sha=SHA1)
        )

    assert _found(tmp_path) == []


def test_the_same_file_under_github_still_gets_every_rule(tmp_path):
    _write(tmp_path, ".github/workflows/pr.yml", _GITHUB_ONLY_RISKS.format(sha=SHA1))
    _write(
        tmp_path, ".github/workflows/ci.yml", _workflow(["uses: actions/checkout@v4"])
    )

    findings = scan_github_actions(tmp_path)
    rules = {item["rule_id"] for item in findings}

    assert {"SKY-D290", "SKY-D291", "SKY-D294"} <= rules
    tag = [item for item in findings if item["value"] == "actions/checkout@v4"]
    assert tag and tag[0]["low_risk_context"]["reason"] == "github-owned-action-tag"
    assert {item["provider"] for item in findings} == {"github_actions"}


def test_only_the_repository_workflow_folder_runs(tmp_path):
    step = _workflow(["uses: vendor/tool@v1"])
    _write(tmp_path, "templates/app/.gitea/workflows/ci.yml", step)
    _write(tmp_path, "vendor/lib/.forgejo/workflows/ci.yml", step)
    _write(tmp_path, ".gitea/workflows/nested/ci.yml", step)
    _write(tmp_path, ".gitea/ci.yml", step)
    nested_checkout = tmp_path / "modules" / "tool"
    _write(nested_checkout, ".forgejo/workflows/ci.yml", step)
    (nested_checkout / ".git").mkdir()

    assert [
        item["file"].removeprefix(str(tmp_path))
        for item in scan_github_actions(tmp_path)
    ] == ["/modules/tool/.forgejo/workflows/ci.yml"]


def test_a_workflow_file_scanned_alone_is_checked(tmp_path):
    path = _write(
        tmp_path, "copy/.gitea/workflows/ci.yml", _workflow(["uses: vendor/tool@v1"])
    )

    assert [item["line"] for item in scan_github_actions(path)] == [7]


def test_unreadable_forge_workflow_is_skipped_without_blocking(tmp_path):
    _write(tmp_path, ".gitea/workflows/broken.yml", "jobs: [\n")
    _write(tmp_path, ".forgejo/workflows/list.yml", "- not a mapping\n")
    errors = []

    assert scan_github_actions(tmp_path, analysis_errors=errors) == []
    assert errors == []


def test_inline_and_project_ignores_apply(tmp_path):
    _write(
        tmp_path,
        ".gitea/workflows/ci.yml",
        _workflow(
            [
                "uses: vendor/tool@v1  # skylos: ignore[SKY-D292] reviewed tag",
                "run: make",
                "uses: vendor/other@v1",
            ],
            job_extra="    container: node:20\n",
        ),
    )

    assert _found(tmp_path) == [
        ("SKY-D292", 10, "HIGH", "vendor/other@v1"),
        ("SKY-D296", 6, "MEDIUM", "node:20"),
    ]
    assert _found(tmp_path, ignore={"SKY-D292"}) == [
        ("SKY-D296", 6, "MEDIUM", "node:20")
    ]
    assert _found(tmp_path, ignore={"SKY-D292", "SKY-D296"}) == []


def test_changed_files_select_forge_workflows(tmp_path):
    _write(tmp_path, ".gitea/workflows/ci.yml", _workflow(["uses: vendor/tool@v1"]))
    _write(tmp_path, ".forgejo/workflows/ci.yml", _workflow(["uses: vendor/tool@v1"]))

    selected = scan_github_actions(
        tmp_path, changed_files={".forgejo/workflows/ci.yml"}
    )

    assert [item["provider"] for item in selected] == ["forgejo_actions"]


def _git(repo, *args):
    env = {
        key: value for key, value in os.environ.items() if not key.startswith("GIT_")
    }
    subprocess.run(
        [
            "git",
            "-c",
            f"core.hooksPath={repo / '.disabled-hooks'}",
            "-C",
            str(repo),
            *args,
        ],
        check=True,
        capture_output=True,
        env=env,
    )


def test_subfolder_scan_checks_the_repository_forge_workflows(tmp_path):
    repo = tmp_path / "repo"
    _write(repo, ".gitea/workflows/ci.yml", _workflow(["uses: vendor/tool@v1"]))
    _write(repo, ".forgejo/workflows/ci.yml", _workflow(["uses: vendor/tool@v2"]))
    _write(repo, "src/app.py", "answer = 42\n")
    _git(repo, "init", "-q")

    findings = scan_config_files(repo / "src")

    assert sorted((item["provider"], item["value"]) for item in findings) == [
        ("forgejo_actions", "vendor/tool@v2"),
        ("gitea_actions", "vendor/tool@v1"),
    ]
