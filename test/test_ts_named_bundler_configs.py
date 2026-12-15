"""Bundler configs with a qualifier in their name, and the files they swap in."""

import json

import pytest

from skylos.analyzer import analyze

APP = {
    "package.json": json.dumps({"name": "app", "devDependencies": {"vite": "8", "webpack": "5", "@playwright/test": "1"}}),
    "index.html": '<script type="module" src="/src/main.ts"></script>\n',
    "src/main.ts": 'import { open } from "@desk/api/core";\nopen();\n',
    "preview/mock-core.ts": (
        "function prepare() { return 1; }\n"
        "export function open() { return prepare(); }\n"
        "export function spare() { return 2; }\n"
    ),
}
HEAD = 'import path from "node:path";\nimport { defineConfig } from "vite";\n'


def _config(value, find="@desk/api/core", extra=""):
    return (
        HEAD
        + extra
        + f'export default defineConfig({{ resolve: {{ alias: [{{ find: "{find}", replacement: {value} }}] }} }});\n'
    )


def _unused(tmp_path, files):
    for name, text in files.items():
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    report = json.loads(
        analyze(
            str(tmp_path),
            conf=60,
            grep_verify=False,
            grep_cache=False,
            enable_danger=False,
            enable_secrets=False,
        )
    )
    names = {
        item["name"]
        for key in ("unused_functions", "unused_exports", "unused_variables")
        for item in report.get(key, [])
    }
    paths = {
        item["file"].replace("\\", "/").split(tmp_path.name + "/", 1)[-1]
        for item in report.get("unused_files", [])
    }
    return names, paths


@pytest.mark.parametrize(
    ("value", "extra"),
    [
        ('r("mock-core.ts")', 'const r = (f: string) => path.resolve(process.cwd(), "preview", f);\n'),
        ('path.resolve("preview/mock-core.ts")', ""),
        ('path.resolve(__dirname, "mock-core.ts")', ""),
        ('path.join(import.meta.dirname, "mock-core")', ""),
        ('"./mock-core.ts"', ""),
    ],
)
def test_a_named_config_keeps_the_module_it_swaps_in(tmp_path, value, extra):
    names, paths = _unused(
        tmp_path, {**APP, "preview/vite.preview.config.ts": _config(value, extra=extra)}
    )
    assert paths == set()
    assert "spare" in names
    assert not {"open", "prepare"} & names


@pytest.mark.parametrize(
    "name",
    [
        "vite.preview.config.ts",
        "tools/webpack.prod.config.js",
        "e2e/playwright.smoke.config.ts",
        "build/webpack.config.js",
        "jest.integration.config.cjs",
    ],
)
def test_a_named_tool_config_is_not_an_unused_file(tmp_path, name):
    _, paths = _unused(tmp_path, {**APP, name: "export default {};\n"})
    assert name not in paths


@pytest.mark.parametrize(
    "name",
    [
        "src/app.preview.config.ts",
        "src/vite.helpers.ts",
        "src/invite.old.config.ts",
        "src/rollup.old.config.ts",
    ],
)
def test_another_unimported_file_is_still_unused(tmp_path, name):
    _, paths = _unused(tmp_path, {**APP, name: "export const a = 1;\n"})
    assert name in paths


@pytest.mark.parametrize(
    "config",
    [
        _config('path.resolve(__dirname, "missing.ts")'),
        _config("process.env.MOCK"),
        "// replacement: mock-core.ts\nexport default {};\n",
    ],
)
def test_a_config_that_swaps_nothing_in_keeps_the_report(tmp_path, config):
    _, paths = _unused(tmp_path, {**APP, "preview/vite.preview.config.ts": config})
    assert paths == {"preview/mock-core.ts"}


def test_a_swap_for_another_module_leaves_its_exports_unused(tmp_path):
    config = _config('path.resolve(__dirname, "mock-core.ts")', find="@desk/api/other")
    names, _ = _unused(tmp_path, {**APP, "preview/vite.preview.config.ts": config})
    assert "open" in names


def test_a_swap_only_reaches_importers_of_its_own_package(tmp_path):
    other = {
        "other/package.json": json.dumps({"name": "other", "devDependencies": {"vite": "8"}}),
        "other/preview/mock-desk.ts": "export function open() {}\n",
        "other/preview/vite.preview.config.ts": _config(
            'path.resolve(__dirname, "mock-desk.ts")'
        ),
    }
    files = {name: text for name, text in APP.items() if not name.startswith("preview")}
    names, _ = _unused(tmp_path, {**files, **other})
    assert "open" in names


def test_a_project_file_wins_over_a_named_config(tmp_path):
    files = {
        **APP,
        "src/main.ts": 'import { open } from "./core";\nopen();\n',
        "src/core.ts": "export function open() {}\n",
        "preview/vite.preview.config.ts": _config(
            'path.resolve(__dirname, "mock-core.ts")', find="./core"
        ),
    }
    names, _ = _unused(tmp_path, files)
    assert "open" in names
