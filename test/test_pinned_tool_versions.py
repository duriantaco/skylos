"""SKY-D341 asks for a pinned tool.

An exact version is pinned whether it is written in the command, in the
workflow's ``env:`` or in the job's matrix.
"""

import textwrap

import pytest

from skylos.rules.config.cicd.github_actions import scan_github_actions_file
from skylos.security.command_guard import scan_shell_command
from test.fixture_paths import write_fixture


def _rules(tmp_path, source, relative=".github/workflows/ci.yml"):
    path = write_fixture(tmp_path, relative, textwrap.dedent(source))
    return [f["rule_id"] for f in scan_github_actions_file(path, root=tmp_path)]


def _runs_unpinned_tool(command):
    return "SKY-D341" in {risk.rule_id for risk in scan_shell_command(command)}


@pytest.mark.parametrize(
    "command",
    [
        "npx -y typescript@5.6.2 -p .",
        "npx --yes @scope/tool@1.2.3-beta.1 run",
        "npx -y -p typescript@5.6.2 tsc -p .",
        "npx -y --package=typescript@5.6.2 -- tsc",
        "npm exec --yes --package=typescript@5.6.2 -- tsc",
        "pnpm dlx cowsay@1.6.0 hi",
        "yarn dlx -p typescript@5.6.2 tsc",
        "npx -y a@1.0.0 x && npx -y b@2.0.0",
    ],
)
def test_exact_version_is_pinned(command):
    assert not _runs_unpinned_tool(command)


@pytest.mark.parametrize(
    "command",
    ["yarn install", "yarn install --immutable", "yarn install --frozen-lockfile"],
)
def test_yarns_own_install_command_is_not_a_script(command):
    assert not _runs_unpinned_tool(command)


@pytest.mark.parametrize(
    "command",
    [
        "yarn setup",
        "yarn postinstall",
        "yarn run install",
        "yarn run setup",
        "yarn dlx tool",
        "npm run install",
        "pnpm run install",
    ],
)
def test_setup_scripts_and_registry_runners_stay_reported(command):
    assert _runs_unpinned_tool(command)


@pytest.mark.parametrize(
    "command",
    [
        "npx -y typescript",
        "npx -y typescript@latest",
        "npx -y typescript@5",
        "npx -y typescript@5.6",
        "npx -y typescript@^5.6.2",
        "npx -y typescript@5.6.2.evil",
        "npx -y typescript@npm:other@5.6.2",
        "npx -y github:owner/repo#1.2.3",
        'npx -y "typescript@$TS"',
        "npx -y -p typescript@5.6.2 -p other tsc",
        "npx -y --registry https://example.com typescript@5.6.2",
        "npx -y npm@10.0.0 install tool@latest",
        "npx -y a@1.0.0 x && npx -y b",
        "npx -y a@1.0.0 x\nnpx -y b",
        "npm exec -y tool",
        "pnpm dlx tool",
        "yarn dlx tool@next",
        "npm run setup",
    ],
)
def test_anything_but_an_exact_version_is_reported(command):
    assert _runs_unpinned_tool(command)


PINNED_JOB = """\
    on: push
    permissions: {}
    env:
      TS: 7.0.2
    jobs:
      build:
        runs-on: ubuntu-latest
        strategy:
          matrix:
            include:
              - tool: 2.1.289
              - tool: 2.1.309
                types: true
        steps:
          - uses: actions/checkout@v4
          - run: echo hi
          - run: npx -y -p "typescript@$TS" tsc -p .
    """


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("$TS", "$TS"),
        ("$TS", "${TS}"),
        ("$TS", "${{ env.TS }}"),
        ("$TS", "${{ matrix.tool }}"),
        ("TS: 7.0.2", "TS: ${{ matrix.tool }}"),
    ],
)
def test_version_fixed_by_the_workflow_is_pinned(tmp_path, old, new):
    source = PINNED_JOB.replace(old, new)
    if new.startswith("TS: $"):
        source = source.replace(new, "TS: 1").replace(
            "        steps:", "        env:\n          TS: ${{ matrix.tool }}\n        steps:"
        )
    assert "SKY-D341" not in _rules(tmp_path, source)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("TS: 7.0.2", "TS: latest"),
        ("TS: 7.0.2", 'TS: "7"'),
        ("TS: 7.0.2", "TS: ${{ vars.TS }}"),
        ("TS: 7.0.2", "TS: ${{ inputs.ts }}"),
        ("TS: 7.0.2", "ts: 7.0.2"),
        ("$TS", "$OTHER"),
        ("$TS", "${TS:-latest}"),
        ("$TS", "${{ matrix.types }}"),
        ("$TS", "${{ github.event.inputs.ts }}"),
        ("run: echo hi", 'run: echo "TS=latest" >> "$GITHUB_ENV"'),
        ("run: echo hi", "uses: ./.github/actions/pick-version"),
        ("run: npx", "run: TS=$(cat v.txt); npx"),
        ("run: npx", "run: read -r TS < v.txt; npx"),
        ("run: npx", "run: source ./env.sh; npx"),
        ("runs-on: ubuntu-latest", "runs-on: ubuntu-latest\n        env: {TS: next}"),
        ("          - tool: 2.1.309", "          - tool: 2.1.309\n              - x: 1"),
    ],
)
def test_version_the_workflow_does_not_fix_is_reported(tmp_path, old, new):
    assert old in PINNED_JOB
    source = PINNED_JOB.replace(old, new)
    if new.endswith("x: 1"):
        source = source.replace("$TS", "${{ matrix.tool }}")
    assert "SKY-D341" in _rules(tmp_path, source)


def test_step_value_wins_over_a_changed_job_value(tmp_path):
    source = PINNED_JOB.replace(
        "run: echo hi", 'run: echo "TS=latest" >> "$GITHUB_ENV"'
    ).replace(
        "run: npx", "env:\n              TS: 5.6.2\n            run: npx"
    )
    assert "SKY-D341" not in _rules(tmp_path, source)
