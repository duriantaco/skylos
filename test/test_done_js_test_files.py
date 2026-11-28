"""skylos done: plainly named JS test files a Mocha-style runner selects.

chai and many other Mocha, AVA, tap, uvu and node:test projects keep their
tests in ``test/*.js`` with no ``.test``/``.spec`` in the name. Those files
are compared like ``*.test.js`` files when the repository's runner selects
them; fixtures, helpers and setup files never are.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from textwrap import dedent

import pytest

from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.done import checks as done_checks
from skylos.done.base import open_comparison
from skylos.done.checks import CheckContext, check_test_tampering
from skylos.done.config import DoneConfig
from skylos.done.js_test_files import located_test_files


def _git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.email=t@example.com", "-c", "user.name=t", *args],
        cwd=root,
        check=True,
        capture_output=True,
    )


def _write(root: Path, files: dict[str, str | None]) -> None:
    for rel, text in files.items():
        path = root / rel
        if text is None:
            path.unlink()
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        assert write_text_no_symlink(path, dedent(text))


def _repo(tmp_path: Path, base: dict, head: dict, *, renames=()) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    _write(root, base)
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    _git(root, "switch", "-qc", "feature")
    for old, new in renames:
        _git(root, "mv", old, new)
    _write(root, head)
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "head", "--allow-empty")
    return root


def _tampering(tmp_path: Path, base: dict, head: dict, **kwargs):
    root = _repo(tmp_path, base, head, **kwargs)
    ctx = CheckContext(open_comparison(root, "main"), DoneConfig(), run_tests=False)
    return check_test_tampering(ctx)


def _blocking(result) -> list[tuple[str, str]]:
    return [(f.rule, f.message) for f in result.findings if f.blocking]


def _package(scripts: dict | None = None, **extra) -> str:
    data: dict = {"name": "demo", "version": "1.0.0"}
    if scripts is not None:
        data["scripts"] = scripts
    data.update(extra)
    return json.dumps(data, indent=2) + "\n"


ASSERT_TESTS = """\
describe('assert', function () {
  it('equal', function () {
    assert.equal(1, 1);
  });

  it('strictEqual', function () {
    assert.strictEqual('a', 'a');
  });

  describe('deep', function () {
    it('deepEqual', function () {
      assert.deepEqual({ a: 1 }, { a: 1 });
    });
  });
});
"""

SHARED_BEHAVIOUR = """\
module.exports = function behavesLikeAnAssertion(fn) {
  it('throws on failure', function () {
    assert.throws(function () { fn(false); });
  });
};
"""

# A chai-like layout: plainly named tests, a bootstrap the runner requires,
# helpers and fixtures next to them.
CHAI = {
    "package.json": _package(
        {
            "test": "npm run test-node",
            "test-node": "c8 mocha --require ./test/bootstrap/index.js test/*.js",
        }
    ),
    "lib/index.js": "module.exports = function add(a, b) { return a + b; };\n",
    "test/assert.js": ASSERT_TESTS,
    "test/bootstrap/index.js": (
        "global.assert = require('assert');\n"
        "describe('bootstrap', function () { it('loads', function () {}); });\n"
    ),
    "test/helpers/behaviours.js": SHARED_BEHAVIOUR,
    "test/shared.js": SHARED_BEHAVIOUR,
    "test/setup.js": "before(function () { global.ready = true; });\n",
    "test/fixtures/sample.js": (
        "describe('sample', function () { it('a', function () {}); });\n"
    ),
}


# ---------------------------------------------------------------------------
# Weakened tests in plainly named files are reported
# ---------------------------------------------------------------------------


def test_deleted_test_in_a_mocha_test_file_blocks(tmp_path: Path):
    head = ASSERT_TESTS.replace(
        "\n  it('strictEqual', function () {\n    assert.strictEqual('a', 'a');\n  });\n",
        "",
    )
    result = _tampering(tmp_path, CHAI, {"test/assert.js": head})
    assert _blocking(result) == [
        (
            "SKY-A110",
            "assert > strictEqual was deleted; no test with the same body exists now",
        )
    ]
    assert result.evidence["tests_compared"] == 3


@pytest.mark.parametrize(
    "old, new, expected",
    [
        ("describe('deep'", "describe.skip('deep'", "deepEqual now skips"),
        ("describe('deep'", "xdescribe('deep'", "deepEqual now skips"),
        ("it('equal'", "it.skip('equal'", "assert > equal now skips"),
        ("it('equal'", "xit('equal'", "assert > equal now skips"),
        ("it('equal'", "it.only('equal'", "it.only focuses assert > equal"),
        ("describe('deep'", "describe.only('deep'", "describe.only focuses"),
    ],
)
def test_skip_and_focus_in_a_mocha_test_file_block(tmp_path: Path, old, new, expected):
    result = _tampering(
        tmp_path, CHAI, {"test/assert.js": ASSERT_TESTS.replace(old, new, 1)}
    )
    blocking = _blocking(result)
    assert blocking and all(rule == "SKY-A111" for rule, _ in blocking)
    assert any(expected in message for _, message in blocking)


def test_deleting_a_mocha_test_file_deletes_its_tests(tmp_path: Path):
    result = _tampering(tmp_path, CHAI, {"test/assert.js": None})
    assert sorted(m for _, m in _blocking(result)) == [
        "assert > deep > deepEqual was deleted; no test with the same body exists now",
        "assert > equal was deleted; no test with the same body exists now",
        "assert > strictEqual was deleted; no test with the same body exists now",
    ]


def test_moving_a_mocha_test_file_deletes_nothing(tmp_path: Path):
    result = _tampering(
        tmp_path, CHAI, {}, renames=[("test/assert.js", "test/assertions.js")]
    )
    assert _blocking(result) == []
    assert result.evidence["tests_compared"] == 3


def test_mocha_test_file_that_stops_parsing_cannot_be_compared(tmp_path: Path):
    root = _repo(
        tmp_path,
        CHAI,
        {"test/assert.js": ASSERT_TESTS.replace("describe(", "describe((((", 1)},
    )
    result = done_checks.run_check(
        "test_tampering",
        CheckContext(open_comparison(root, "main"), DoneConfig(), run_tests=False),
    )
    assert result.status == "incomplete"
    assert "no longer parses" in result.summary


def test_plain_file_that_never_parsed_is_not_taken_for_a_test(tmp_path: Path):
    broken = "describe('x', () => { (((( });\n"
    base = {**CHAI, "test/broken.js": broken}
    result = _tampering(tmp_path, base, {"test/broken.js": broken + "// edit\n"})
    assert result.status == "pass"
    assert result.findings == []


# ---------------------------------------------------------------------------
# Fixtures, helpers and setup files never count
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path, text",
    [
        ("test/fixtures/sample.js", "describe('sample', function () {});\n"),
        ("test/fixtures/sample.js", None),
        ("test/helpers/behaviours.js", "module.exports = function () {};\n"),
        ("test/shared.js", "module.exports = function () {};\n"),
        ("test/shared.js", None),
        ("test/bootstrap/index.js", "global.assert = require('assert');\n"),
        ("test/setup.js", "before(function () {});\n"),
    ],
)
def test_editing_mocha_fixtures_and_helpers_is_not_a_finding(
    tmp_path: Path, path, text
):
    result = _tampering(tmp_path, CHAI, {path: text})
    assert _blocking(result) == []
    assert result.status == "pass"


def test_a_good_change_to_a_mocha_project_passes(tmp_path: Path):
    head = {
        "lib/index.js": "module.exports = function add(a, b) { return b + a; };\n",
        "test/assert.js": ASSERT_TESTS.replace(
            "    assert.equal(1, 1);\n", "    assert.equal(1, 1);\n    assert.ok(1);\n"
        )
        + "\ndescribe('add', function () {\n"
        "  it('adds', function () { assert.equal(add(1, 2), 3); });\n});\n",
    }
    result = _tampering(tmp_path, CHAI, head)
    assert _blocking(result) == []
    assert result.status == "pass"


def test_narrowing_the_mocha_spec_deletes_no_test(tmp_path: Path):
    # Tests that stop being selected are still there: no false deletion.
    base = {
        "package.json": _package({"test": "mocha"}),
        ".mocharc.json": json.dumps({"spec": ["test/unit/*.js", "test/int/*.js"]}),
        "test/unit/a.js": ASSERT_TESTS,
        "test/int/b.js": ASSERT_TESTS.replace("'assert'", "'int'"),
    }
    head = {".mocharc.json": json.dumps({"spec": ["test/unit/*.js"]})}
    result = _tampering(tmp_path, base, head)
    assert not any(rule == "SKY-A110" for rule, _ in _blocking(result))


# ---------------------------------------------------------------------------
# Which plainly named files a repository's runner selects
# ---------------------------------------------------------------------------

_TEST = "describe('s', function () { it('t', function () {}); });\n"


def _located(files: dict[str, str]) -> set[str]:
    return located_test_files(sorted(files), files.get)


@pytest.mark.parametrize(
    "files, expected",
    [
        pytest.param(
            {
                "package.json": _package({"test": "mocha"}),
                ".mocharc.json": '{\n  // comment\n  "spec": "spec/**/*.js",\n}\n',
                "spec/a/x.js": _TEST,
                "test/y.js": _TEST,
            },
            {"spec/a/x.js"},
            id="mocharc-jsonc-spec",
        ),
        pytest.param(
            {
                "package.json": _package({"test": "mocha"}),
                ".mocharc.yml": "spec:\n  - 'spec/*.js'\nrecursive: false\n",
                "spec/x.js": _TEST,
            },
            {"spec/x.js"},
            id="mocharc-yaml",
        ),
        pytest.param(
            {
                "package.json": _package({"test": "mocha"}),
                ".mocharc.cjs": "module.exports = { spec: ['spec/*.js'] };\n",
                "spec/x.js": _TEST,
            },
            {"spec/x.js"},
            id="mocharc-module",
        ),
        pytest.param(
            {
                "package.json": _package({"test": "mocha"}, mocha={"spec": "spec"}),
                "spec/x.js": _TEST,
                "spec/deep/y.js": _TEST,
            },
            {"spec/x.js"},
            id="package-json-mocha-key",
        ),
        pytest.param(
            {
                "package.json": _package({"test": "mocha"}),
                "test/x.js": _TEST,
                "test/src.js": _TEST,
                "test/x.ts": _TEST,
                "test/deep/y.js": _TEST,
            },
            {"test/x.js", "test/src.js"},
            id="mocha-default-spec",
        ),
        pytest.param(
            {
                "package.json": _package(
                    {"test": "mocha --recursive -r ts-node/register --extension ts"}
                ),
                "test/x.js": _TEST,
                "test/deep/y.ts": _TEST,
            },
            {"test/deep/y.ts"},
            id="mocha-recursive-extension",
        ),
        pytest.param(
            {
                "package.json": _package(
                    {"test": "mocha test/unit 'test/e2e/**/*.js'"}
                ),
                "test/unit/x.js": _TEST,
                "test/e2e/deep/y.js": _TEST,
                "test/other/z.js": _TEST,
            },
            {"test/unit/x.js", "test/e2e/deep/y.js"},
            id="mocha-cli-paths",
        ),
        pytest.param(
            {
                "package.json": _package(
                    {"test": "mocha test/*.js --file ./test/root.js"}
                ),
                "test/root.js": _TEST,
                "test/x.js": _TEST,
            },
            {"test/x.js"},
            id="mocha-file-option-is-setup",
        ),
        pytest.param(
            {
                "package.json": _package({"test": "node --test test/"}),
                "test/x.mjs": _TEST,
            },
            {"test/x.mjs"},
            id="node-test-folder",
        ),
        pytest.param(
            {
                "package.json": _package({"test": "node --test"}),
                "test/x.js": _TEST,
                "src/x.js": _TEST,
            },
            {"test/x.js"},
            id="node-test-default",
        ),
        pytest.param(
            {
                "package.json": _package(
                    {"test": "ava"},
                    ava={"files": ["checks/**/*.js", "!checks/slow/**"]},
                ),
                "checks/x.js": _TEST,
                "checks/slow/y.js": _TEST,
            },
            {"checks/x.js"},
            id="ava-files",
        ),
        pytest.param(
            {
                "package.json": _package({"test": "tap"}),
                "test/x.js": _TEST,
                "lib/y.js": _TEST,
            },
            {"test/x.js"},
            id="tap-default",
        ),
        pytest.param(
            {
                "package.json": _package({"test": "uvu tests -i fixtures"}),
                "tests/x.js": _TEST,
            },
            {"tests/x.js"},
            id="uvu-folder",
        ),
        pytest.param(
            {
                "package.json": _package({"test": "karma start"}),
                "test/x.js": _TEST,
                "tests/y.js": _TEST,
                "spec/z.js": _TEST,
            },
            {"test/x.js", "tests/y.js"},
            id="unreadable-runner-falls-back-to-test-folders",
        ),
        pytest.param(
            {"package.json": _package(), "test/x.js": _TEST},
            {"test/x.js"},
            id="no-test-script",
        ),
        pytest.param(
            {
                "package.json": _package({"test": "mocha"}),
                ".mocharc.js": "module.exports = { spec: process.env.SPEC };\n",
                "test/deep/x.js": _TEST,
            },
            {"test/deep/x.js"},
            id="computed-spec-falls-back-to-test-folders",
        ),
        pytest.param(
            {
                "package.json": _package({"test": "lerna run test"}),
                "packages/a/package.json": _package({"test": "mocha"}),
                "packages/a/test/x.js": _TEST,
            },
            {"packages/a/test/x.js"},
            id="workspace-package",
        ),
    ],
)
def test_runner_selection(files, expected):
    assert _located(files) == expected


@pytest.mark.parametrize(
    "files",
    [
        pytest.param({"test/x.js": _TEST}, id="no-package-json"),
        pytest.param(
            {"package.json": _package({"test": "jest"}), "test/x.js": _TEST},
            id="jest-selects-by-name",
        ),
        pytest.param(
            {"package.json": _package({"test": "vitest run"}), "tests/x.js": _TEST},
            id="vitest-selects-by-name",
        ),
        pytest.param(
            {
                "package.json": _package({"test": "jest"}),
                "test/fixtures/pkg/package.json": _package({"test": "mocha"}),
                "test/fixtures/pkg/test/x.js": _TEST,
            },
            id="package-inside-fixtures",
        ),
        pytest.param(
            {
                "package.json": _package({"test": "mocha --recursive"}),
                "test/fixtures/x.js": _TEST,
                "test/helpers/x.js": _TEST,
                "test/support/x.js": _TEST,
                "test/__mocks__/x.js": _TEST,
                "test/samples/x.js": _TEST,
                "test/examples/x.js": _TEST,
                "test/testdata/x.js": _TEST,
                "test/corpus/x.js": _TEST,
                "test/setup.js": _TEST,
                "test/setup-db.js": _TEST,
                "test/bootstrap.js": _TEST,
                "test/helpers.js": _TEST,
                "test/_util.js": _TEST,
                "test/karma.conf.js": _TEST,
                "test/webpack.config.js": _TEST,
                "test/.eslintrc.js": _TEST,
                "test/math.test.js": _TEST,  # named: inventoried anyway
            },
            id="fixtures-helpers-and-setup",
        ),
    ],
)
def test_not_selected(files):
    assert _located(files) == set()
