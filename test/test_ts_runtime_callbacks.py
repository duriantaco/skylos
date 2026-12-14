"""Externally invoked JS callbacks still have to be real runtime entries."""

import json

import pytest

from skylos.analyzer import analyze
from test.fixture_paths import write_fixture


def _unused(root):
    report = json.loads(
        analyze(
            str(root),
            grep_cache=False,
            enable_danger=False,
            enable_quality=False,
            enable_secrets=False,
        )
    )
    assert not report.get("analysis_errors")
    return {
        item["name"]
        for group in ("unused_functions", "unused_exports", "unused_imports")
        for item in report.get(group, ())
    }


def _plugin(root, target, *, manifest=True, exported=True):
    if manifest:
        write_fixture(root, ".claude-plugin/plugin.json", '{"name":"sample"}')
    write_fixture(root, "hooks/hooks.json", json.dumps({"modules": [target]}))
    write_fixture(
        root,
        "hooks/ui/start.ts",
        "function prepare() { return 1 }\n"
        + ("export " if exported else "")
        + "function register(on: Function) { on(prepare()) }\n"
        + "function abandoned() {}\n"
        + "export function spare() {}\n",
    )


def test_declared_hook_export_is_a_runtime_root(tmp_path):
    _plugin(tmp_path, "./ui/start.ts")
    names = _unused(tmp_path)
    assert not names & {"prepare", "register"}
    assert {"abandoned", "spare"} <= names


@pytest.mark.parametrize(
    "target,manifest,exported",
    [
        ("./ui/other.ts", True, True),
        ("./ui/start.ts", False, True),
        ("./ui/start.ts", True, False),
        ("../../hooks/ui/start.ts", True, True),
    ],
)
def test_runtime_root_requires_manifest_path_and_export(
    tmp_path, target, manifest, exported
):
    _plugin(tmp_path, target, manifest=manifest, exported=exported)
    assert {"register", "spare", "abandoned"} <= _unused(tmp_path)


@pytest.mark.parametrize(
    "name,source",
    [
        ("job.jxa.js", 'ObjC.import("Foundation")\n'),
        ("job.js", "#!/usr/bin/osascript -l JavaScript\n"),
    ],
)
def test_automation_invokes_the_top_level_run_handler(tmp_path, name, source):
    write_fixture(
        tmp_path,
        name,
        source + "function helper() { return 1 }\n"
        "function run(args) { return helper() }\nfunction other() {}\n",
    )
    assert _unused(tmp_path) == {"other"}


@pytest.mark.parametrize(
    "name,source",
    [
        ("job.jxa.js", '// ObjC.import("Foundation")\n'),
        ("job.js", 'ObjC.import("Foundation")\n'),
        ("job.jxa.js", 'const ObjC = require("mock"); ObjC.import("Foundation")\n'),
        ("job.js", "#!/usr/bin/env node\n"),
    ],
)
def test_lookalike_automation_handler_is_unused(tmp_path, name, source):
    write_fixture(tmp_path, name, source + "function run(args) { return 1 }\n")
    assert "run" in _unused(tmp_path)


def test_automation_handler_is_local_to_its_script(tmp_path):
    write_fixture(
        tmp_path, "task.jxa.js", 'ObjC.import("Foundation")\nfunction run() {}\n'
    )
    write_fixture(tmp_path, "ordinary.js", "function run() {}\n")
    assert "run" in _unused(tmp_path)


def test_mod_entry_ignores_symlinked_config(tmp_path):
    _plugin(tmp_path, "./ui/start.ts")
    config = tmp_path / "hooks/hooks.json"
    real = config.with_suffix(".saved")
    config.rename(real)
    config.symlink_to(real)
    assert "register" in _unused(tmp_path)


def _test_imports(root, source, filename="test/unit.test.ts"):
    write_fixture(
        root,
        "lib.ts",
        "export function work() {}\nexport function extra() {}\n",
    )
    write_fixture(root, filename, source)
    report = json.loads(analyze(str(root), grep_cache=False))
    assert not report.get("analysis_errors")
    return {item["name"] for item in report.get("unused_imports", ())}


@pytest.mark.parametrize("extension", ["ts", "js", "mts", "mjs"])
def test_unread_sibling_in_test_module(tmp_path, extension):
    names = _test_imports(
        tmp_path,
        'import { work, extra } from "../lib";\nwork();\n',
        f"tests/unit.spec.{extension}",
    )
    assert names == {"extra"}


@pytest.mark.parametrize(
    "source",
    [
        'import { work, extra } from "../lib"; work(); extra();',
        'import { work, extra } from "../lib"; work(); eval("extra()");',
        'import { work, extra } from "../lib"; work(); const s = "extra";',
        'import { work, extra } from "../lib"; work(); ex\\u0074ra();',
        'import { work, extra } from "external"; work();',
        'import { work, extra } from "../lib";',
        'import { work, extra as alias } from "../lib"; work();',
        'import { work, type Extra } from "../lib"; work();',
        'import { extra } from "../lib";',
    ],
)
def test_ambiguous_test_import_keeps_folder_protection(tmp_path, source):
    assert not _test_imports(tmp_path, source)
