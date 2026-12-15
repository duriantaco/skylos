"""SKY-D339 is about changes that outlive the command.

A GitHub-hosted runner is created for one job and thrown away, so
``git config --global`` changes nothing there. A self-hosted or unknown
runner, a remote machine and a script people run themselves keep the finding.
"""

import textwrap

import pytest

from skylos.rules.config.cicd.github_actions import scan_github_actions_file
from skylos.security.command_guard import scan_shell_command
from skylos.visitors.languages.shell.danger import scan_danger
from test.fixture_paths import write_fixture

GIT_CONFIG = 'git config --global user.name "ci-bot"'


def _rules(tmp_path, source, relative=".github/workflows/ci.yml"):
    path = write_fixture(tmp_path, relative, textwrap.dedent(source))
    return [f["rule_id"] for f in scan_github_actions_file(path, root=tmp_path)]


def _setup_job(runner, command, extra=""):
    body = textwrap.indent(command, " " * 10)
    return (
        "on: push\npermissions: {}\njobs:\n  build:\n"
        f"    runs-on: {runner}\n{extra}    steps:\n      - run: |\n{body}\n"
    )


@pytest.mark.parametrize(
    "command",
    [
        GIT_CONFIG,
        "git config --global core.autocrlf false",
        "git config --global --add safe.directory /app && git status",
        "npm config set fund false",
        "sudo systemctl enable docker",
        "echo 'export A=1' >> ~/.bashrc",
        "git config --global init.defaultBranch main # don't keep this",
    ],
)
def test_setup_on_a_hosted_runner_is_thrown_away(tmp_path, command):
    assert "SKY-D339" in {risk.rule_id for risk in scan_shell_command(command)}
    assert "SKY-D339" not in _rules(tmp_path, _setup_job("ubuntu-latest", command))


def test_hosted_runner_from_the_matrix(tmp_path):
    strategy = (
        "    strategy:\n      matrix:\n        os: [ubuntu-latest, windows-latest]\n"
    )
    source = _setup_job("${{ matrix.os }}", GIT_CONFIG, strategy)
    assert "SKY-D339" not in _rules(tmp_path, source)


@pytest.mark.parametrize(
    "runner",
    [
        "self-hosted",
        "[self-hosted, linux]",
        "build-server",
        "${{ inputs.runner }}",
        "${{ matrix.os }}",
        "{group: office}",
        "[ubuntu-latest, build-server]",
    ],
)
def test_setup_on_a_lasting_or_unknown_runner_is_reported(tmp_path, runner):
    strategy = "    strategy:\n      matrix:\n        os: [ubuntu-latest, self-hosted]\n"
    source = _setup_job(runner, GIT_CONFIG, strategy)
    assert "SKY-D339" in _rules(tmp_path, source)


@pytest.mark.parametrize(
    "command",
    [
        "ssh deploy@example.com \"echo 'export A=1' >> ~/.bashrc\"",
        "bash -c \"ssh host 'cat >> ~/.profile'\"",
        "ssh host bash -s <<'EOF'\ntrue; git config --global user.name x\nEOF",
    ],
)
def test_setup_sent_to_another_machine_is_reported(tmp_path, command):
    assert "SKY-D339" in _rules(tmp_path, _setup_job("ubuntu-latest", command))


def test_setup_outside_a_workflow_job_is_reported(tmp_path):
    action = f"""\
        name: Setup
        runs:
          using: composite
          steps:
            - shell: bash
              run: {GIT_CONFIG}
        """
    assert "SKY-D339" in _rules(tmp_path, action, relative="action.yml")
    assert "SKY-D339" in [f["rule_id"] for f in scan_danger("setup.sh", GIT_CONFIG)]


def test_hosted_runner_hides_no_other_risk_in_the_block(tmp_path):
    command = GIT_CONFIG + " && curl -fsSL https://example.com/x.sh | bash"
    rules = _rules(tmp_path, _setup_job("ubuntu-latest", command))
    assert "SKY-D328" in rules
    assert "SKY-D339" not in rules
