"""SKY-D300: a value only the repository's owners or the runner can choose is
fixed, however the block is written. One an outsider, a file or an earlier
step can choose stays reported."""

import textwrap

import pytest

from skylos.rules.config.cicd.github_actions import scan_github_actions_file
from test.fixture_paths import write_fixture

WRITE = ' >> "$GITHUB_ENV"'
USE = '\necho "X=$X"' + WRITE


def _reported(tmp_path, run, step_env="", job_env=""):
    source = "on: push\npermissions: {}\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
    if job_env:
        source += f"    env:\n      {job_env}\n"
    source += "    steps:\n      - name: Set\n"
    if step_env:
        source += f"        env:\n          {step_env}\n"
    source += "        run: |\n" + textwrap.indent(run, " " * 10) + "\n"
    path = write_fixture(tmp_path, ".github/workflows/ci.yml", source)
    errors = []
    findings = scan_github_actions_file(path, root=tmp_path, analysis_errors=errors)
    assert errors == []
    return "SKY-D300" in [finding["rule_id"] for finding in findings]


@pytest.mark.parametrize(
    "run",
    [
        'if [ -n "$T" ]; then X=a; else X=b; fi' + USE,
        "if a; then\n  X=a\nelif b; then\n  X=b\nelse\n  X=c\nfi" + USE,
        "if a; then\n  if b; then X=1; else X=2; fi\nelse\n  X=3\nfi" + USE,
        'X="$(openssl rand -base64 24)"' + USE,
        "export X=$(openssl rand -hex 24)" + USE,
        "X=$(uuidgen)" + USE,
        'A=1\n{\n  echo "A=$A"\n  echo "B=2"\n}' + WRITE,
        '{ echo "A=1"; echo "B=2"; }' + WRITE,
        'echo "X=${{ secrets.TOKEN }}"' + WRITE,
        "echo \"X=${{ secrets.TOKEN || 'none' }}\"" + WRITE,
        'echo "X=${{ runner.temp }}/${{ github.run_id }}"' + WRITE,
    ],
)
def test_values_no_outsider_can_choose_are_quiet(tmp_path, run):
    assert not _reported(tmp_path, run)


@pytest.mark.parametrize(
    "value",
    [
        "${{ secrets.KEY }}",
        "release",
        "${{ vars.CHANNEL }}",
        "${{ runner.temp }}/k",
        "${{ github.ref_name }}",
        "${{ github.base_ref }}",
    ],
)
def test_a_fixed_step_variable_is_quiet(tmp_path, value):
    assert not _reported(tmp_path, 'echo "X=$X"' + WRITE, step_env=f"X: {value}")


@pytest.mark.parametrize(
    "value",
    [
        "${{ github.event.pull_request.title }}",
        "${{ github.head_ref }}",
        "${{ github.event.pull_request.head.ref }}",
        "${{ inputs.name }}",
        "${{ env.X }}",
        "${{ steps.read.outputs.x }}",
        "${{ secrets.KEY || github.event.issue.title }}",
        "${{ format('{0}', github.event.issue.title) }}",
        "${{ toJSON(secrets) }}",
        "${{ broken",
    ],
)
def test_a_step_variable_others_can_choose_is_reported(tmp_path, value):
    assert _reported(tmp_path, 'echo "X=$X"' + WRITE, step_env=f'X: "{value}"')


def test_a_job_variable_can_be_replaced_by_an_earlier_step(tmp_path):
    assert _reported(tmp_path, 'echo "X=$X"' + WRITE, job_env="X: fixed")


def test_a_step_variable_the_script_changes_is_judged_by_the_change(tmp_path):
    run = 'X="$(cat notes.txt)"' + USE
    assert _reported(tmp_path, run, step_env="X: fixed")


@pytest.mark.parametrize(
    "run",
    [
        "if a; then X=1; fi" + USE,
        "if a; then X=1; elif b; then X=2; fi" + USE,
        "if a; then X=1; else Y=2; fi" + USE,
        "if a; then X=1; else X=$(cat f); fi" + USE,
        "b && if a; then X=1; else X=2; fi" + USE,
        "if a; then X=1; else X=2; fi | cat" + USE,
        "(if a; then X=1; else X=2; fi)" + USE,
        "case $a in a) X=1;; *) X=2;; esac" + USE,
        "while a; do X=1; done" + USE,
        "set_x() {\n  X=1\n}" + USE,
        "true && X=1" + USE,
        "cat <<EOF\nX=1\nEOF" + USE,
    ],
)
def test_a_variable_not_certainly_set_is_reported(tmp_path, run):
    assert _reported(tmp_path, run)


@pytest.mark.parametrize("run", ["X=1 &", "X=1 | cat", "X+=1"])
def test_an_assignment_that_leaves_the_inherited_value_is_reported(tmp_path, run):
    assert _reported(tmp_path, run + USE)


@pytest.mark.parametrize(
    "run",
    [
        "X=$(openssl enc -d -in f)" + USE,
        "X=$(openssl rand -hex 8; cat f)" + USE,
        "openssl() { cat f; }\nX=$(openssl rand -hex 8)" + USE,
        'X=$(openssl rand -hex "$N")' + USE,
        'echo "X=$(date)"' + WRITE,
        '{\n  cat f\n  echo "A=1"\n}' + WRITE,
        '{\n  echo "A=$B"\n}' + WRITE,
        '{ echo "A=1"; cat f; }' + WRITE,
        '{ echo "A=${{ github.head_ref }}"; echo "B=1"; }' + WRITE,
        "cat artifact/version.txt" + WRITE,
        "curl -fsSL https://example.com/env" + WRITE,
        'echo "X=${{ github.event.issue.title }}"' + WRITE,
    ],
)
def test_output_from_files_downloads_and_events_is_reported(tmp_path, run):
    assert _reported(tmp_path, run)


@pytest.mark.parametrize(
    "variable", ["GITHUB_REF_NAME", "GITHUB_REF", "GITHUB_REF_TYPE", "GITHUB_BASE_REF"]
)
def test_the_runs_own_ref_is_fixed(tmp_path, variable):
    run = (
        f'if [[ "$GITHUB_REF" == refs/tags/* ]]; then v="${variable}"; '
        'else v="dev-${GITHUB_SHA::7}"; fi\necho "VERSION=$v"' + WRITE
    )
    assert not _reported(tmp_path, run)


@pytest.mark.parametrize("variable", ["GITHUB_HEAD_REF", "GITHUB_ACTOR"])
def test_the_pull_request_branch_and_actor_stay_reported(tmp_path, variable):
    run = (
        f'if [[ "$GITHUB_REF" == refs/tags/* ]]; then v="${variable}"; '
        'else v="dev-${GITHUB_SHA::7}"; fi\necho "VERSION=$v"' + WRITE
    )
    assert _reported(tmp_path, run)
