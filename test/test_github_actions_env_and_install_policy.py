"""SKY-D300 reads where a value written to GITHUB_ENV/GITHUB_PATH comes
from, and SKY-D312 reads the package manager's script policy. Each quiet
shape sits next to the variant that stays reported."""

import json

import pytest

from skylos.reporting.listing import is_gate_exempt_review
from skylos.rules.config.cicd.github_actions import scan_github_actions
from test.fixture_paths import write_fixture

HEADER = (
    "name: build\non: [pull_request]\npermissions: {}\njobs:\n  build:\n"
    "    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"
)


def _workflow(run: str, extra: str = "") -> str:
    body = "".join(f"          {line}\n" for line in run.splitlines())
    return HEADER + extra + "      - run: |\n" + body


def _rules(tmp_path, workflow: str, rule_id: str, files=None) -> list[dict]:
    write_fixture(tmp_path, ".github/workflows/ci.yml", workflow)
    for name, text in (files or {}).items():
        write_fixture(tmp_path, name, text)
    return [f for f in scan_github_actions(tmp_path) if f["rule_id"] == rule_id]


@pytest.mark.parametrize(
    "run",
    [
        (
            'TOOL="vendor/tool.py"\n'
            'if [ ! -f "$TOOL" ]; then\n'
            '  TOOL="$GITHUB_ACTION_PATH/vendor/tool.py"\n'
            "fi\n"
            'echo "TOOL=$TOOL" >> "$GITHUB_ENV"\n'
            'echo "TOOL_DIR=$(dirname "$TOOL")" >> "$GITHUB_ENV"'
        ),
        'mkdir -p "$RUNNER_TEMP/bin"\necho "$RUNNER_TEMP/bin" >> "$GITHUB_PATH"',
        'set +e\nmake check\nstatus=$?\necho "CHECK_STATUS=$status" >> "$GITHUB_ENV"',
        'VERSION=1.4.2\n[ -n "$VERSION" ] && echo "VERSION=$VERSION" >> "$GITHUB_ENV"',
    ],
)
def test_values_built_from_literals_and_runner_paths_are_not_reported(tmp_path, run):
    assert _rules(tmp_path, _workflow(run), "SKY-D300") == []


@pytest.mark.parametrize(
    "run",
    [
        'if [ -f x ]; then TOOL=vendor/tool.py; fi\necho "TOOL=$TOOL" >> "$GITHUB_ENV"',
        'NAME="${NAME:-fallback}"\necho "NAME=$NAME" >> "$GITHUB_ENV"',
        'NAME=fixed\nread -r NAME < notes.txt\necho "NAME=$NAME" >> "$GITHUB_ENV"',
        'NAME=fixed\nNAME="$(cat notes.txt)"\necho "NAME=$NAME" >> "$GITHUB_ENV"',
        'echo "BRANCH=$GITHUB_HEAD_REF" >> "$GITHUB_ENV"',
        "echo 'TITLE=${{ github.event.pull_request.title }}' >> \"$GITHUB_ENV\"",
        'NAME=fixed\neval "$SETUP"\necho "NAME=$NAME" >> "$GITHUB_ENV"',
        'for NAME in $(ls); do echo "NAME=$NAME" >> "$GITHUB_ENV"; done',
        'echo "DIR=$(dirname "$UPLOADED")" >> "$GITHUB_ENV"',
    ],
)
def test_values_from_data_or_inherited_variables_stay_reported(tmp_path, run):
    assert len(_rules(tmp_path, _workflow(run), "SKY-D300")) == 1


def test_a_windows_job_is_judged_by_the_line_alone(tmp_path):
    workflow = _workflow('V=1\necho "V=$V" >> "$GITHUB_ENV"').replace(
        "ubuntu-latest", "windows-latest"
    )
    assert len(_rules(tmp_path, workflow, "SKY-D300")) == 1


def _package(manager: str) -> str:
    return json.dumps({"name": "app", "packageManager": manager})


@pytest.mark.parametrize(
    "run,files",
    [
        ("pnpm install --frozen-lockfile", {"package.json": _package("pnpm@10.4.1")}),
        ("bun install --frozen-lockfile", {"package.json": _package("bun@1.2.0")}),
        ("bun install", {}),
        ("npm ci", {"package.json": "{}", ".npmrc": "ignore-scripts=true\n"}),
        (
            "yarn install",
            {"package.json": "{}", ".yarnrc.yml": "enableScripts: false\n"},
        ),
        ("npm ci --ignore-scripts", {}),
    ],
)
def test_installs_that_run_no_dependency_scripts_are_not_reported(tmp_path, run, files):
    assert _rules(tmp_path, _workflow(run), "SKY-D312", files) == []


def test_the_working_directory_selects_the_project(tmp_path):
    files = {
        "package.json": _package("pnpm@9.15.0"),
        "web/package.json": _package("pnpm@10.4.1"),
    }
    extra = "    defaults:\n      run:\n        working-directory: web\n"
    workflow = HEADER.replace("    steps:\n", extra + "    steps:\n", 1)
    workflow += "      - run: pnpm install\n"
    assert _rules(tmp_path, workflow, "SKY-D312", files) == []


@pytest.mark.parametrize(
    "run,files",
    [
        ("pnpm install --frozen-lockfile", {"package.json": _package("pnpm@9.15.0")}),
        ("pnpm install", {"package.json": "{}"}),
        (
            "pnpm install",
            {
                "package.json": _package("pnpm@10.4.1"),
                "pnpm-workspace.yaml": "dangerouslyAllowAllBuilds: true\n",
            },
        ),
        ("npm ci", {"package.json": "{}"}),
        (
            "npm install -g some-cli",
            {"package.json": "{}", ".npmrc": "ignore-scripts=true\n"},
        ),
        ("npm ci # add --ignore-scripts later", {"package.json": "{}"}),
    ],
)
def test_installs_that_run_dependency_scripts_stay_reported(tmp_path, run, files):
    assert len(_rules(tmp_path, _workflow(run), "SKY-D312", files)) == 1


@pytest.mark.parametrize(
    ("run", "files"),
    [
        ("bun install", {"package.json": '{"trustedDependencies": ["example-addon"]}'}),
        (
            "pnpm install",
            {
                "package.json": _package("pnpm@10.8.0"),
                "pnpm-workspace.yaml": "onlyBuiltDependencies:\n  - example-addon\n",
            },
        ),
        (
            "pnpm install",
            {
                "package.json": _package("pnpm@11.0.0"),
                "pnpm-workspace.yaml": "allowBuilds:\n  example-addon: true\n",
            },
        ),
    ],
)
def test_install_policy_counts_approved_dependency_scripts(tmp_path, run, files):
    findings = _rules(tmp_path, _workflow(run), "SKY-D312", files)
    assert [finding["severity"] for finding in findings] == ["MEDIUM"]
    assert not is_gate_exempt_review(findings[0])
    disabled = tmp_path / "disabled"
    disabled.mkdir()
    assert _rules(disabled, _workflow(run + " --ignore-scripts"), "SKY-D312", files) == []


@pytest.mark.parametrize(
    ("env_name", "npmrc", "ignore_config", "reported"),
    [
        ("NPM_CONFIG_IGNORE_SCRIPTS", "ignore-scripts=true\n", "", True),
        ("PNPM_CONFIG_IGNORE_SCRIPTS", "", "", False),
        (None, "", "ignoreScripts: true\n", False),
    ],
)
def test_pnpm_11_uses_its_own_script_settings(tmp_path, env_name, npmrc, ignore_config, reported):
    workflow = _workflow("pnpm install")
    if env_name:
        workflow = f"env:\n  {env_name}: 'true'\n" + workflow
    files = {
        "package.json": _package("pnpm@11.0.0"),
        "pnpm-workspace.yaml": ignore_config + "allowBuilds:\n  example-addon: true\n",
        ".npmrc": npmrc,
    }
    findings = _rules(tmp_path, workflow, "SKY-D312", files)
    assert bool(findings) == reported


@pytest.mark.parametrize("step_disables", [True, False])
def test_install_uses_the_steps_ignore_scripts_setting(tmp_path, step_disables):
    workflow = (
        "env:\n  NPM_CONFIG_IGNORE_SCRIPTS: "
        f"'{str(not step_disables).lower()}'\n"
        + HEADER
        + "      - run: npm ci\n        env:\n          NPM_CONFIG_IGNORE_SCRIPTS: "
        f"'{str(step_disables).lower()}'\n"
    )
    findings = _rules(tmp_path, workflow, "SKY-D312")
    assert bool(findings) == (not step_disables)


def test_bun_default_trust_policy_is_a_review_when_dependencies_are_present(tmp_path):
    files = {"package.json": '{"dependencies": {"example-addon": "1.0.0"}}'}
    findings = _rules(tmp_path, _workflow("bun install"), "SKY-D312", files)
    assert len(findings) == 1
    assert is_gate_exempt_review(findings[0])
    assert findings[0]["severity"] == "LOW"
    assert findings[0]["review_item"] == {
        "kind": "dependency_script_policy",
        "blocking": False,
    }


def test_the_finding_points_at_the_install_not_an_earlier_comment(tmp_path):
    workflow = (
        HEADER.replace(
            "      - uses:", "      # npm ci runs here later\n      - uses:", 1
        )
        + "      - run: npm ci\n"
    )
    findings = _rules(tmp_path, workflow, "SKY-D312", {"package.json": "{}"})
    assert [finding["line"] for finding in findings] == [len(workflow.splitlines())]


def _with_pnpm_setup(version: str) -> str:
    setup = (
        "      - uses: pnpm/action-setup@v4\n"
        f"        with:\n          version: {version}\n"
    )
    return HEADER + setup


@pytest.mark.parametrize("version,reported", [("10.12.1", 0), ("'^11'", 0), ("9", 1)])
def test_pnpm_installed_by_the_setup_action_sets_the_policy(
    tmp_path, version, reported
):
    workflow = _with_pnpm_setup(version) + "      - run: pnpm install\n"
    findings = _rules(tmp_path, workflow, "SKY-D312", {"package.json": "{}"})
    assert len(findings) == reported


def test_a_setup_action_after_the_install_does_not_set_the_policy(tmp_path):
    workflow = (
        HEADER
        + "      - run: pnpm install\n"
        + "      - uses: pnpm/action-setup@v4\n        with:\n          version: 10\n"
    )
    findings = _rules(tmp_path, workflow, "SKY-D312", {"package.json": "{}"})
    assert len(findings) == 1


COMPOSITE = (
    "name: install\nruns:\n  using: composite\n  steps:\n"
    "    - shell: bash\n      run: yarn install --immutable\n"
)
YARN_POLICY = {"package.json": "{}", ".yarnrc.yml": "enableScripts: false\n"}


def _composite_rules(tmp_path, workflow: str, files: dict) -> list[dict]:
    write_fixture(tmp_path, ".github/actions/setup/action.yml", COMPOSITE)
    return _rules(tmp_path, workflow, "SKY-D312", files)


def test_a_local_action_called_by_the_repository_uses_its_policy(tmp_path):
    workflow = HEADER + "      - uses: ./.github/actions/setup\n"
    assert _composite_rules(tmp_path, workflow, YARN_POLICY) == []


@pytest.mark.parametrize(
    "uses,files",
    [
        ("./.github/actions/setup", {"package.json": "{}"}),
        ("./.github/actions/setup-node", YARN_POLICY),
        ("other/repo/.github/actions/setup@v1", YARN_POLICY),
    ],
)
def test_an_action_without_a_known_project_policy_stays_reported(tmp_path, uses, files):
    workflow = HEADER + f"      - uses: {uses}\n"
    findings = _composite_rules(tmp_path, workflow, files)
    assert [finding["file"].endswith("action.yml") for finding in findings] == [True]
