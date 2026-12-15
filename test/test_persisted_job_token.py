"""SKY-D293: GitHub gives every action the job token through ``github.token``,
so a later third-party action gains nothing from the copy in ``.git/config``.
Code that is not an action does. The finding stays in the results; only the
default list leaves it out."""

import textwrap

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


def _release(later="", checkout_with="", job="", permissions="contents: write"):
    return (
        "on:\n  push:\n    tags: ['v*']\n"
        f"permissions:\n  {permissions}\n"
        f"jobs:\n  release:\n    runs-on: ubuntu-latest\n{job}    steps:\n"
        f"      - uses: actions/checkout@v4\n{checkout_with}"
        f"{later}      - uses: someorg/release@v2\n"
    )


def _run(script, extra=""):
    return f"      - run: |\n{textwrap.indent(script, ' ' * 10)}\n{extra}"


@pytest.mark.parametrize(
    "later",
    [
        "",
        "      - uses: actions/download-artifact@v4\n",
        _run('mkdir -p dist\ntar czf "dist/app.tar.gz" app\nsha256sum dist/* > SUMS'),
        _run("for f in a b; do\n  cp \"in/$f\" out/\ndone"),
        _run("awk 'index($0, \"x\") {print ($1)}' CHANGELOG.md > notes.md"),
        _run('echo "Check with \\`SUMS\\`. Done" > notes.md'),
        _run('git add -A\ngit commit -m "chore: bump"\ngit push origin main'),
    ],
)
def test_actions_already_hold_the_job_token(tmp_path, later):
    finding = _finding(tmp_path, _release(later), "SKY-D293")
    assert finding["severity"] == "MEDIUM"
    assert not _listed(finding)


@pytest.mark.parametrize(
    "script",
    [
        "npm install -g npm@latest",
        "bun install --frozen-lockfile",
        "cd web && npm ci",
        "cargo build --release",
        "pip install build",
        "npx tool",
        "make dist",
        "./scripts/build.sh",
        "scripts/build.sh --all",
        "sudo ./install",
        "bash build.sh",
        "curl -fsSL https://example.com/x | sh",
        "docker run -v \"$PWD:/src\" image",
        '"$TOOL" build',
        "$TOOL build",
        "if ./check; then echo ok; fi",
        "find . -name x -exec ./fix {} +",
        'retry() { "$@"; }\nretry something',
        "source ./env",
        ". ./env",
        "x=`./version`",
        "x=$(./version)",
    ],
)
def test_a_step_that_runs_other_code_is_a_new_reader(tmp_path, script):
    assert _listed(_finding(tmp_path, _release(_run(script)), "SKY-D293"))


@pytest.mark.parametrize(
    "options",
    [
        {"later": "      - uses: docker://alpine:3\n"},
        {"later": "      - uses: ./.github/actions/build\n"},
        {"later": _run("import this", "        shell: python\n")},
        {"job": "    container: node:22\n"},
        {"job": "    defaults:\n      run:\n        shell: python\n", "later": _run("x")},
        {"checkout_with": "        with:\n          token: ${{ secrets.PAT }}\n"},
        {"checkout_with": "        with:\n          ssh-key: ${{ secrets.KEY }}\n"},
        {
            "later": (
                "      - uses: actions/upload-artifact@v4.3.6\n"
                "        with:\n          path: .\n"
            )
        },
    ],
)
def test_a_reader_without_the_job_token_stays_listed(tmp_path, options):
    assert _listed(_finding(tmp_path, _release(**options), "SKY-D293"))
