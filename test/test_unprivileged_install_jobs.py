"""SKY-D312: an install script in a job with nothing to take is a smaller risk
than one beside a token or a secret. The finding stays in the results; only
the default list leaves it out."""

import pytest

from skylos.reporting.listing import low_risk_context
from skylos.rules.config.cicd.github_actions import scan_github_actions_file
from test.fixture_paths import write_fixture


def _finding(tmp_path, source, rule_id):
    path = write_fixture(tmp_path, ".github/workflows/ci.yml", source)
    errors = []
    findings = scan_github_actions_file(path, root=tmp_path, analysis_errors=errors)
    assert errors == []
    (finding,) = [item for item in findings if item["rule_id"] == rule_id]
    return finding


def _listed(finding):
    return low_risk_context(finding) is None


INSTALL = """\
on: [push, pull_request]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
      - run: npm ci
      - run: npm test
"""


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("", ""),
        ("permissions:\n  contents: read", "permissions: {}"),
        ("permissions:\n  contents: read", "permissions: read-all"),
        ("  test:\n", "  test:\n    permissions:\n      contents: read\n"),
        ("npm ci\n", "npm ci\n        env:\n          T: ${{ secrets.GITHUB_TOKEN }}\n"),
        (
            "runs-on: ubuntu-latest",
            "strategy:\n      matrix:\n        os: [ubuntu-latest, macos-latest]\n"
            "    runs-on: ${{ matrix.os }}",
        ),
    ],
)
def test_install_scripts_in_a_job_with_nothing_to_take(tmp_path, old, new):
    finding = _finding(tmp_path, INSTALL.replace(old, new, 1), "SKY-D312")
    assert finding["severity"] == "MEDIUM"
    assert not _listed(finding)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("permissions:\n  contents: read\n", ""),
        ("permissions:\n  contents: read", "permissions:"),
        ("permissions:\n  contents: read", "permissions: write-all"),
        ("contents: read", "contents: write"),
        ("contents: read", "id-token: write"),
        ("contents: read", "contents: ${{ inputs.level }}"),
        ("  test:\n", "  test:\n    permissions:\n      packages: write\n"),
        ("runs-on: ubuntu-latest", "runs-on: self-hosted"),
        ("runs-on: ubuntu-latest", "runs-on: ${{ inputs.runner }}"),
        ("  test:\n", "  test:\n    outputs:\n      v: ${{ steps.a.outputs.v }}\n"),
        ("  test:\n", "  test:\n    env:\n      T: ${{ secrets.NPM_TOKEN }}\n"),
        ("jobs:\n", "env:\n  T: ${{ secrets.NPM_TOKEN }}\njobs:\n"),
        ("npm test\n", "npm test\n        env:\n          T: ${{ toJSON(secrets) }}\n"),
        ("npm test\n", "npm test\n        env:\n          T: ${{ secrets['KEY'] }}\n"),
        ("npm test\n", "npm test\n      - uses: actions/upload-artifact@v4\n"),
        ("npm test\n", "npm test\n      - uses: actions/cache@v4\n"),
        ("npm test\n", "npm test\n      - uses: ./.github/actions/publish\n"),
    ],
)
def test_install_scripts_beside_something_to_take_stay_listed(tmp_path, old, new):
    assert old in INSTALL
    assert _listed(_finding(tmp_path, INSTALL.replace(old, new, 1), "SKY-D312"))


def test_install_scripts_in_a_composite_action_stay_listed(tmp_path):
    source = (
        "name: Build\nruns:\n  using: composite\n  steps:\n"
        "    - shell: bash\n      run: npm ci\n"
    )
    path = write_fixture(tmp_path, "action.yml", source)
    findings = scan_github_actions_file(path, root=tmp_path)
    (finding,) = [item for item in findings if item["rule_id"] == "SKY-D312"]
    assert _listed(finding)
