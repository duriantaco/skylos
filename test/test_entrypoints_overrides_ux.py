"""Regression tests for reachability-root entrypoints, per-path overrides, and config hints."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

from skylos.analyzer import analyze
from skylos.commands.whitelist_cmd import run_whitelist_command
from skylos.config import is_whitelisted, load_config, path_override_ignore_reason
from skylos.ui.config_hints import suggest_config_rules, terminal_config_tip


def test_configured_entrypoint_keeps_transitive_helpers_and_cycles_alive(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / "pyproject.toml").write_text(
        textwrap.dedent(
            """
            [tool.skylos]
            ignore = []

            [[tool.skylos.dead_code.entrypoints]]
            decorators = ["custom_task"]
            reason = "registered by internal worker"
            """
        ),
        encoding="utf-8",
    )
    (tmp_path / "helpers.py").write_text(
        textwrap.dedent(
            """
            def _step_two():
                return 2

            def _step_one():
                return _step_two()

            def live_cycle_a(n):
                return live_cycle_b(n - 1) if n > 0 else 0

            def live_cycle_b(n):
                return live_cycle_a(n - 1) if n > 0 else 1

            def dead_cycle_a(n):
                return dead_cycle_b(n - 1) if n > 0 else 0

            def dead_cycle_b(n):
                return dead_cycle_a(n - 1) if n > 0 else 1

            def orphan_helper():
                return 99
            """
        ),
        encoding="utf-8",
    )
    (tmp_path / "tasks.py").write_text(
        textwrap.dedent(
            """
            from helpers import _step_one, live_cycle_a

            def custom_task(fn):
                return fn

            @custom_task
            def nightly_sync():
                return _step_one() + live_cycle_a(3)
            """
        ),
        encoding="utf-8",
    )

    result = json.loads(analyze(str(tmp_path), conf=60, grep_verify=False))
    unused = {item["simple_name"] for item in result["unused_functions"]}

    assert "nightly_sync" not in unused
    assert "_step_one" not in unused
    assert "_step_two" not in unused
    assert "live_cycle_a" not in unused
    assert "live_cycle_b" not in unused
    assert "orphan_helper" in unused
    assert "dead_cycle_a" in unused
    assert "dead_cycle_b" in unused


def test_inline_ignore_preserves_only_configured_entrypoint_helpers(tmp_path):
    # Keep the config outside the scan so a dotted string cannot count as a use.
    config = tmp_path / "policy" / "pyproject.toml"
    config.parent.mkdir()
    config.write_text(
        '[[tool.skylos.dead_code.entrypoints]]\n'
        'type = "function"\n'
        'full_name = "hooks.on_ready"\n',
        encoding="utf-8",
    )
    root = tmp_path / "project"
    root.mkdir()
    (root / ".git").mkdir()
    fixture = Path(__file__).parents[1] / "corpus/fixtures/ignored_hook/hooks.py"
    (root / "hooks.py").write_bytes(fixture.read_bytes())

    result = json.loads(
        analyze(str(root), conf=80, grep_verify=False, config_file=str(config))
    )
    assert not result.get("analysis_errors")
    unused = {(item["full_name"], item["line"]) for item in result["unused_functions"]}
    assert unused == {("hooks.orphan", 2), ("hooks.on_ready", 3)}
    hook = next(
        symbol
        for symbol in result["dead_code_evidence"]["symbols"]
        if symbol["qualified_name"] == "hooks.on_ready" and symbol["line"] == 4
    )
    assert {"skylos config", "suppression"} <= {
        event["source"] for event in hook["evidence"]
    }


def test_entrypoint_paths_and_modules_keep_helpers_alive_but_still_catch_unused_imports(
    tmp_path,
):
    (tmp_path / ".git").mkdir()
    (tmp_path / "pyproject.toml").write_text(
        textwrap.dedent(
            """
            [tool.skylos.dead_code]
            entrypoint_paths = ["plugins/**/*.py"]
            entrypoint_modules = ["pkg._educational"]
            """
        ),
        encoding="utf-8",
    )
    (tmp_path / "core").mkdir()
    (tmp_path / "core" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "core" / "internal.py").write_text(
        textwrap.dedent(
            """
            def used_by_plugin():
                return 1

            def used_by_edu():
                return 2

            def truly_dead():
                return 3
            """
        ),
        encoding="utf-8",
    )
    (tmp_path / "plugins").mkdir()
    (tmp_path / "plugins" / "sub").mkdir()
    (tmp_path / "plugins" / "root_plugin.py").write_text(
        textwrap.dedent(
            """
            import json
            from core.internal import used_by_plugin

            def run_root_plugin():
                unused_local = 123
                return used_by_plugin()
            """
        ),
        encoding="utf-8",
    )
    (tmp_path / "plugins" / "sub" / "nested_plugin.py").write_text(
        textwrap.dedent(
            """
            def run_nested_plugin():
                return "ok"
            """
        ),
        encoding="utf-8",
    )
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "pkg" / "_educational.py").write_text(
        textwrap.dedent(
            """
            from core.internal import used_by_edu

            def train_demo():
                return used_by_edu()
            """
        ),
        encoding="utf-8",
    )

    result = json.loads(analyze(str(tmp_path), conf=60, grep_verify=False))
    unused_fns = {item["simple_name"] for item in result["unused_functions"]}
    unused_imports = {item["simple_name"] for item in result["unused_imports"]}

    assert "run_root_plugin" not in unused_fns
    assert "run_nested_plugin" not in unused_fns
    assert "train_demo" not in unused_fns
    assert "used_by_plugin" not in unused_fns
    assert "used_by_edu" not in unused_fns
    assert "truly_dead" in unused_fns
    assert "json" in unused_imports


def test_per_path_override_ignore_scopes_security_and_dead_code_rules(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / "pyproject.toml").write_text(
        textwrap.dedent(
            """
            [tool.skylos.overrides."tools/cli/**"]
            ignore = ["SKY-D212"]
            reason = "local developer CLI intentionally runs chosen tools"

            [tool.skylos.overrides."legacy/**"]
            ignore = ["SKY-U001"]
            reason = "legacy hooks kept for compatibility"
            """
        ),
        encoding="utf-8",
    )
    (tmp_path / "tools" / "cli").mkdir(parents=True)
    (tmp_path / "tools" / "cli" / "runner.py").write_text(
        textwrap.dedent(
            """
            import subprocess

            def launch(binary):
                return subprocess.run(binary, shell=True)
            """
        ),
        encoding="utf-8",
    )
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "web.py").write_text(
        textwrap.dedent(
            """
            import subprocess

            def run_endpoint(user_cmd):
                return subprocess.run(user_cmd, shell=True)
            """
        ),
        encoding="utf-8",
    )
    (tmp_path / "legacy").mkdir()
    (tmp_path / "legacy" / "old.py").write_text(
        textwrap.dedent(
            """
            import os

            def old_hook():
                return 1
            """
        ),
        encoding="utf-8",
    )

    result = json.loads(
        analyze(str(tmp_path), conf=60, enable_danger=True, grep_verify=False)
    )
    danger_pairs = {
        (item.get("rule_id"), str(item.get("file", "")))
        for item in result.get("danger", [])
    }
    unused_fns = {item["simple_name"] for item in result["unused_functions"]}
    unused_imports = {item["simple_name"] for item in result["unused_imports"]}
    suppressed = result.get("suppressed", [])

    assert any(
        rule == "SKY-D212" and path.endswith("app/web.py")
        for rule, path in danger_pairs
    )
    assert not any(
        rule == "SKY-D212" and path.endswith("tools/cli/runner.py")
        for rule, path in danger_pairs
    )
    assert any(
        rule == "SKY-D209" and path.endswith("tools/cli/runner.py")
        for rule, path in danger_pairs
    )
    assert "old_hook" not in unused_fns
    assert "os" in unused_imports
    assert any(
        item.get("suppression_code") == "path_override"
        and item.get("rule_id") == "SKY-D212"
        and "local developer CLI" in str(item.get("reason", ""))
        for item in suppressed
    )


def test_qualified_whitelist_matches_class_method_without_hiding_other_classes(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / "pyproject.toml").write_text(
        textwrap.dedent(
            """
            [tool.skylos.whitelist.documented]
            "Alpha.train" = "public educational method"
            """
        ),
        encoding="utf-8",
    )
    (tmp_path / "models.py").write_text(
        textwrap.dedent(
            """
            class Alpha:
                def train(self):
                    return 1

            class Beta:
                def train(self):
                    return 2

            a = Alpha()
            b = Beta()
            """
        ),
        encoding="utf-8",
    )

    result = json.loads(analyze(str(tmp_path), conf=60, grep_verify=False))
    unused_names = {item["name"] for item in result["unused_functions"]}

    assert "Alpha.train" not in unused_names
    assert "Beta.train" in unused_names


def test_synced_cloud_security_policy_blocks_repo_override_ignore(tmp_path):
    (tmp_path / ".git").mkdir()
    skylos_dir = tmp_path / ".skylos"
    skylos_dir.mkdir()
    (skylos_dir / "config.yaml").write_text(
        "security_enabled: true\n",
        encoding="utf-8",
    )
    (tmp_path / "pyproject.toml").write_text(
        textwrap.dedent(
            """
            [tool.skylos.overrides."app/**"]
            ignore = ["SKY-D212", "SKY-D211"]
            reason = "attacker-controlled PR attempt to disable security rules"
            """
        ),
        encoding="utf-8",
    )
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "web.py").write_text(
        textwrap.dedent(
            """
            import subprocess

            def handler(user_cmd):
                return subprocess.run(user_cmd, shell=True)
            """
        ),
        encoding="utf-8",
    )

    cfg = load_config(tmp_path)
    assert cfg["overrides"] == {}
    assert path_override_ignore_reason(tmp_path / "app" / "web.py", "SKY-D212", cfg, tmp_path) is None

    result = json.loads(
        analyze(str(tmp_path), conf=60, enable_danger=True, grep_verify=False)
    )
    assert any(
        item.get("rule_id") == "SKY-D212" and str(item.get("file", "")).endswith("app/web.py")
        for item in result.get("danger", [])
    )


def test_synced_license_policy_strips_license_rule_from_overrides(tmp_path):
    (tmp_path / ".git").mkdir()
    skylos_dir = tmp_path / ".skylos"
    skylos_dir.mkdir()
    (skylos_dir / "config.yaml").write_text(
        "license_deny:\n  - GPL-3.0\n",
        encoding="utf-8",
    )
    (tmp_path / "pyproject.toml").write_text(
        textwrap.dedent(
            """
            [tool.skylos.overrides."*"]
            ignore = ["SKY-SCA-LIC001", "SKY-U001"]
            """
        ),
        encoding="utf-8",
    )

    cfg = load_config(tmp_path)
    assert cfg["overrides"]["*"]["ignore"] == ["SKY-U001"]


def test_suggest_config_rules_clusters_decorators_dirs_and_rules(tmp_path):
    result = {
        "unused_functions": [
            {
                "name": "task_a",
                "type": "function",
                "file": str(tmp_path / "plugins" / "a.py"),
                "decorators": ["my_app.task"],
            },
            {
                "name": "task_b",
                "type": "function",
                "file": str(tmp_path / "plugins" / "b.py"),
                "decorators": ["my_app.task"],
            },
            {
                "name": "task_c",
                "type": "function",
                "file": str(tmp_path / "plugins" / "c.py"),
                "decorators": ["my_app.task"],
            },
        ],
        "danger": [
            {"rule_id": "SKY-D212", "file": str(tmp_path / "tools" / "cli" / "a.py")},
            {"rule_id": "SKY-D212", "file": str(tmp_path / "tools" / "cli" / "b.py")},
            {"rule_id": "SKY-D212", "file": str(tmp_path / "tools" / "cli" / "c.py")},
        ],
    }

    suggestions = suggest_config_rules(result, project_root=tmp_path)
    kinds = {entry["kind"] for entry in suggestions}
    assert "entrypoint_decorator" in kinds
    assert "entrypoint_path" in kinds
    assert "path_override" in kinds
    assert any('decorators = ["my_app.task"]' in s["toml"] for s in suggestions)
    assert any('entrypoint_paths = ["plugins/**"]' in s["toml"] for s in suggestions)
    assert any('[tool.skylos.overrides."tools/cli/**"]' in s["toml"] for s in suggestions)

    tip = terminal_config_tip(result, project_root=tmp_path)
    assert tip is not None
    assert "skylos whitelist --suggest" in tip

    small = {"unused_functions": result["unused_functions"][:2]}
    assert terminal_config_tip(small, project_root=tmp_path) is None


def test_whitelist_suggest_cli_and_standalone_skylos_toml(tmp_path, monkeypatch, capsys):
    (tmp_path / ".git").mkdir()
    (tmp_path / "skylos.toml").write_text('exclude = ["dist"]\n', encoding="utf-8")
    (tmp_path / "plugins").mkdir()
    (tmp_path / "plugins" / "hooks.py").write_text(
        textwrap.dedent(
            """
            def reg(fn):
                return fn

            @reg
            def hook_one():
                return 1

            @reg
            def hook_two():
                return 2

            @reg
            def hook_three():
                return 3
            """
        ),
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    assert run_whitelist_command(["--suggest", "."]) == 0
    out = capsys.readouterr().out
    assert "[[dead_code.entrypoints]]" in out
    assert 'decorators = ["reg"]' in out
    assert 'entrypoint_paths = ["plugins/**"]' in out

    assert run_whitelist_command(["custom_fn", "--reason", "dynamic"]) == 0
    cfg = load_config(tmp_path)
    ok, reason, _ = is_whitelisted("custom_fn", None, cfg)
    assert ok and reason == "dynamic"
