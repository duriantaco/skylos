"""Keep each client on the same public Skylos skills and release."""

import argparse
import json
import re
import shlex
from pathlib import Path

import pytest
import yaml

from skylos.cli_core.main_parser import build_main_parser
from skylos.commands import done_cmd, install_hooks_cmd, verify_cmd

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "plugins/skylos"
SKILLS = PLUGIN / "skills"


def _json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_marketplaces_offer_the_shared_plugin_without_automatic_hooks():
    claude = _json(ROOT / ".claude-plugin/marketplace.json")
    codex = _json(ROOT / ".agents/plugins/marketplace.json")
    for catalog in (claude, codex):
        assert catalog["name"] == "skylos"
        entry = next(item for item in catalog["plugins"] if item["name"] == "skylos")
        source = entry["source"]
        if catalog is codex:
            assert entry["policy"]["installation"] == "AVAILABLE"
            assert source["source"] == "local"
            source = source["path"]
        assert (ROOT / source).resolve() == PLUGIN
    assert not (PLUGIN / "hooks").exists()
    assert not (PLUGIN / "hooks.json").exists()
    assert not (PLUGIN / ".mcp.json").exists()


@pytest.mark.parametrize("client", ["claude", "codex", "antigravity"])
def test_client_manifest_follows_release_and_bundles_logo(client):
    path = PLUGIN / f".{client}-plugin/plugin.json"
    manifest = _json(path)
    release = ROOT / "tools/release"
    assert manifest["name"] == "skylos"
    assert manifest["version"] == _json(release / ".release-please-manifest.json")["."]
    updates = _json(release / "release-please-config.json")["packages"]["."][
        "extra-files"
    ]
    assert {
        "type": "json",
        "path": path.relative_to(ROOT).as_posix(),
        "jsonpath": "$.version",
    } in updates
    assert not {"hooks", "mcpServers"} & manifest.keys()
    if client == "codex":
        assert manifest["requires_local_executor"]
        assert PLUGIN / manifest["skills"] == SKILLS
        manifest = manifest["interface"]
    logo = PLUGIN / manifest["icon" if client == "claude" else "logo"]
    assert logo.is_file() and logo.resolve().is_relative_to(PLUGIN)


def _examples(skill):
    text = (SKILLS / skill / "SKILL.md").read_text(encoding="utf-8")
    _, header, body = text.split("---", 2)
    metadata = yaml.safe_load(header)
    assert metadata["name"] == skill
    assert metadata["description"].strip()
    assert not metadata.get("metadata", {}).get("internal")
    return [
        shlex.split(line) for line in re.findall(r"^skylos .+$", body, re.MULTILINE)
    ]


def test_skill_examples_parse_with_the_actual_cli():
    assert {p.name for p in SKILLS.iterdir() if p.is_dir()} == {
        "scan",
        "verify",
        "done",
        "guardrails",
    }
    [scan] = _examples("scan")
    assert scan[0] == "skylos"
    args = build_main_parser(version="test").parse_args(scan[1:])
    assert args.danger and args.secrets and args.no_upload and args.format == "json"

    [verify] = _examples("verify")
    assert verify[:2] == ["skylos", "verify"]
    args = verify_cmd._build_parser().parse_args(verify[2:])
    assert args.diff == "HEAD" and args.output_format == "json" and not args.no_fail

    [done] = _examples("done")
    assert done[:2] == ["skylos", "done"]
    args = done_cmd.build_parser().parse_args(done[2:])
    assert args.format == "json" and not args.no_tests


def test_guardrail_examples_only_preview_supported_hook_installations():
    parser = argparse.ArgumentParser()
    install_hooks_cmd.add_install_hooks_parser(parser.add_subparsers(required=True))
    clients = set()
    for command in _examples("guardrails"):
        assert command[:2] == ["skylos", "agent"]
        args = parser.parse_args(command[2:])
        assert args.dry_run and args.scope == "project"
        clients.add(args.agent)
    assert clients == {"claude", "codex"}
