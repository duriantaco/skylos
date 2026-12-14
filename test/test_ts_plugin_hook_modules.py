"""Claude Code plugins name the modules they load in a hooks file, not an import."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from skylos.analyzer import analyze
from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.visitors.languages.typescript.claude_plugins import plugin_hook_modules

MODULE = """\
import { label } from "./text";

type Host = { on(name: string, run: () => string): void };

function banner(): string {
  return label("ready");
}

function leftover(): string {
  return "never called";
}

export const register = (host: Host) => {
  host.on("start", () => banner());
};
"""
TEXT = """\
export function label(value: string): string {
  return value.toUpperCase();
}

export function forgotten(value: string): string {
  return value;
}
"""
PLUGIN = {"name": "demo", "version": "1.0.0"}


def _project(root: Path, files: dict[str, str | dict]) -> Path:
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        text = content if isinstance(content, str) else json.dumps(content)
        assert write_text_no_symlink(path, text, encoding="utf-8")
    return root


def _unused(root: Path) -> set[str]:
    result = json.loads(
        analyze(
            str(root),
            conf=0,
            grep_verify=False,
            enable_danger=False,
            enable_quality=False,
            enable_secrets=False,
            enable_dependency_hallucinations=False,
        )
    )
    found = {item["name"] for item in result.get("unused_functions", [])}
    found |= {item["name"] for item in result.get("unused_exports", [])}
    found |= {Path(item["file"]).name for item in result.get("unused_files", [])}
    return found


@pytest.mark.parametrize("folder", ["", "plugins/demo/"])
def test_a_listed_module_is_loaded_and_its_dead_code_is_still_reported(
    tmp_path, folder
):
    root = _project(
        tmp_path,
        {
            f"{folder}.claude-plugin/plugin.json": PLUGIN,
            f"{folder}hooks/hooks.json": {"modules": ["./register.ts"]},
            f"{folder}hooks/register.ts": MODULE,
            f"{folder}hooks/text.ts": TEXT,
        },
    )
    assert _unused(root) == {"leftover", "forgotten"}


def test_the_same_files_without_a_plugin_manifest_stay_reported(tmp_path):
    root = _project(
        tmp_path,
        {
            "hooks/hooks.json": {"modules": ["./register.ts"]},
            "hooks/register.ts": MODULE,
            "hooks/text.ts": TEXT,
        },
    )
    assert "banner" in _unused(root)


def test_a_module_the_hooks_file_does_not_list_stays_reported(tmp_path):
    root = _project(
        tmp_path,
        {
            ".claude-plugin/plugin.json": PLUGIN,
            "hooks/hooks.json": {"modules": ["./register.ts"]},
            "hooks/register.ts": MODULE,
            "hooks/text.ts": TEXT,
            "hooks/old.ts": MODULE.replace("banner", "oldBanner"),
        },
    )
    assert {"oldBanner", "leftover"} <= _unused(root)
    assert "banner" not in _unused(root)


@pytest.mark.parametrize("declared", ["./config/live.json", ["./config/live.json"]])
def test_a_hooks_file_named_by_the_manifest_is_read(tmp_path, declared):
    root = _project(
        tmp_path,
        {
            ".claude-plugin/plugin.json": {**PLUGIN, "hooks": declared},
            "config/live.json": {"modules": ["../src/main.ts"]},
            "src/main.ts": MODULE,
        },
    )
    found = plugin_hook_modules([str(root / "src/main.ts")], str(root))
    assert found == {str((root / "src/main.ts").resolve())}


@pytest.mark.parametrize(
    "hooks",
    [
        "{ not json",
        "[]",
        {"modules": None},
        {"modules": [3, "", {"path": "./register.ts"}]},
        {"modules": ["../../outside.ts"]},
        {"hooks": {"Stop": [{"hooks": [{"command": "./register.ts"}]}]}},
    ],
)
def test_unreadable_or_outside_entries_load_nothing(tmp_path, hooks):
    root = _project(
        tmp_path,
        {
            "outside.ts": MODULE,
            "demo/.claude-plugin/plugin.json": PLUGIN,
            "demo/hooks/hooks.json": hooks,
            "demo/hooks/register.ts": MODULE,
        },
    )
    files = [str(root / "outside.ts"), str(root / "demo/hooks/register.ts")]
    assert plugin_hook_modules(files, str(root)) == set()
