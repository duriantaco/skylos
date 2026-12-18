import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml


def _workflow(name):
    path = Path(f".github/workflows/{name}.yml")
    return yaml.safe_load(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    "workflow,dependencies,tag",
    [
        (
            "release-please",
            {"release-please", "pypi-publish"},
            "${{ needs.release-please.outputs.tag_name }}",
        ),
        ("publish", {"build", "publish"}, "${{ needs.build.outputs.release_tag }}"),
    ],
)
def test_mcp_publish_waits_for_the_corresponding_pypi_upload(
    workflow, dependencies, tag
):
    job = _workflow(workflow)["jobs"]["publish-mcp"]
    assert job["uses"] == "./.github/workflows/publish-mcp.yml"
    assert set(job["needs"]) == dependencies
    assert "if" not in job  # A failed or skipped PyPI job must skip MCP too.
    assert job["with"]["release_tag"] == tag
    assert job["permissions"] == {"contents": "read", "id-token": "write"}


def test_mcp_publish_supports_registry_only_retries_with_a_verified_publisher():
    workflow = _workflow("publish-mcp")
    triggers = workflow.get("on", workflow.get(True))
    assert set(triggers) == {"workflow_call", "workflow_dispatch"}
    for trigger in triggers.values():
        assert trigger["inputs"]["release_tag"]["required"] is True
    job = workflow["jobs"]["publish"]
    assert job["permissions"] == {"contents": "read", "id-token": "write"}
    assert "github.ref == 'refs/heads/main'" in job["if"]
    assert "github.repository == 'duriantaco/skylos'" in job["if"]
    assert job["env"]["RELEASE_TAG"] == "${{ inputs.release_tag }}"
    steps = job["steps"]
    commands = "\n".join(step.get("run", "") for step in steps)
    assert "pypi.org/pypi/skylos/${RELEASE_TAG#v}/json" in commands
    assert commands.index("mcp-name: io.github.duriantaco/skylos") < commands.index(
        "mcp-publisher login"
    )
    assert "releases/latest" not in commands
    assert commands.index("sha256sum") < commands.index("tar -xzf")
    assert commands.index("mcp-publisher login github-oidc") < commands.index(
        "mcp-publisher publish --skip-existing submission.json"
    )
    assert not any("pypi-publish" in step.get("uses", "") for step in steps)


@pytest.mark.parametrize(
    "tagged_change,package_change",
    [
        ({}, {}),
        ({"version": "1.2.4"}, {}),
        ({"name": "io.github.example/other"}, {}),
        ({}, {"version": "1.2.4"}),
        ({}, {"identifier": "other"}),
        ({}, {"registryType": "npm"}),
    ],
)
def test_mcp_checks_the_tagged_manifest_before_login(
    tmp_path, tagged_change, package_change
):
    server = json.loads(Path("server.json").read_text(encoding="utf-8"))
    server["version"] = server["packages"][0]["version"] = "1.2.3"
    server.update(tagged_change)
    server["packages"][0].update(package_change)
    result = _check_tag(tmp_path, server)
    if tagged_change or package_change:
        assert result.returncode != 0
        assert "server.json must point to" in result.stderr
    else:
        assert result.returncode == 0, result.stderr
        original = tmp_path / "runner/server.json"
        assert json.loads(original.read_text(encoding="utf-8")) == server


def test_mcp_retry_compares_the_same_fields_the_publisher_sends(tmp_path):
    server = json.loads(Path("server.json").read_text(encoding="utf-8"))
    package = server["packages"][0]
    server["version"] = package["version"] = "1.2.3"
    package["environmentVariables"] = [
        {"name": "OPTIONAL", "isRequired": False, "isSecret": True},
        {"name": "REQUIRED", "isRequired": True},
        {"name": "DEFAULT"},
    ]
    result = _check_tag(tmp_path, server)
    assert result.returncode == 0, result.stderr
    submission = tmp_path / "runner/submission.json"
    del package["environmentVariables"][0]["isRequired"]
    assert json.loads(submission.read_text(encoding="utf-8")) == server


@pytest.mark.parametrize("tag", ["main", "refs/heads/main", "v1.2.3^", "v1.2.3/other"])
def test_mcp_rejects_non_release_refs_before_reading_the_manifest(tmp_path, tag):
    result = _check_tag(tmp_path, {}, tag=tag)
    assert result.returncode != 0
    assert "Expected a release tag" in result.stderr
    assert not (tmp_path / "runner/server.json").exists()


def test_mcp_rejects_a_tag_outside_main(tmp_path):
    result = _check_tag(tmp_path, {}, on_main=False)
    assert result.returncode != 0
    assert "must be a tag on main" in result.stderr


@pytest.mark.parametrize(
    "change",
    [
        {},
        {"version": "1.2.2"},
        {"name": "other"},
        {"description": "<!-- mcp-name: io.github.duriantaco/skylos-extra -->"},
        {"description": "Missing marker"},
    ],
)
def test_mcp_requires_the_expected_pypi_release_and_marker(tmp_path, change):
    info = {
        "name": "skylos",
        "version": "1.2.3",
        "description": "# Skylos\n<!-- mcp-name: io.github.duriantaco/skylos -->\n",
        **change,
    }
    metadata = tmp_path / "runner/pypi.json"
    metadata.parent.mkdir()
    metadata.write_text(json.dumps({"info": info}), encoding="utf-8")
    result = _run_check("pypi", tmp_path, "v1.2.3")
    if change:
        assert result.returncode != 0
        assert "mcp-name marker" in result.stderr
    else:
        assert result.returncode == 0, result.stderr


def _check_tag(tmp_path, server, *, on_main=True, tag="v1.2.3"):
    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, check=True)

    git("init", "-q")
    git("config", "user.name", "Test")
    git("config", "user.email", "test@example.org")
    git("config", "commit.gpgSign", "false")
    git("config", "tag.gpgSign", "false")
    git("commit", "--allow-empty", "-qm", "base")
    manifest = tmp_path / "server.json"
    manifest.write_text(json.dumps(server), encoding="utf-8")
    git("add", "server.json")
    git("commit", "-qm", "release")
    git("tag", "v1.2.3")
    if not on_main:
        git("checkout", "-q", "--detach", "HEAD^")
    manifest.write_text("{}", encoding="utf-8")

    return _run_check("manifest", tmp_path, tag)


def _run_check(step_id, workspace, tag):
    runner = workspace / "runner"
    runner.mkdir(exist_ok=True)
    steps = _workflow("publish-mcp")["jobs"]["publish"]["steps"]
    check = next(step for step in steps if step.get("id") == step_id)
    return subprocess.run(
        ["bash", "-c", check["run"]],
        check=False,
        cwd=workspace,
        env={
            **os.environ,
            "RELEASE_TAG": tag,
            "RUNNER_TEMP": str(runner),
        },
        capture_output=True,
        text=True,
    )
