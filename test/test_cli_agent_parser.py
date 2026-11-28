import re

import pytest

import skylos.cli as cli


@pytest.mark.parametrize("subcommand", ["scan", "remediate", "verify"])
def test_agent_parser_common_runtime_defaults(subcommand):
    parser = cli._build_agent_parser()
    args = parser.parse_args([subcommand, "."])

    assert args.model == cli.DEFAULT_AGENT_MODEL
    assert args.provider is None
    assert args.base_url is None


@pytest.mark.parametrize("subcommand", ["scan", "remediate", "verify"])
def test_agent_parser_common_runtime_flags_round_trip(subcommand):
    parser = cli._build_agent_parser()
    args = parser.parse_args(
        [
            subcommand,
            ".",
            "--model",
            "claude-sonnet-4-20250514",
            "--provider",
            "anthropic",
            "--base-url",
            "https://custom.endpoint",
        ]
    )

    assert args.model == "claude-sonnet-4-20250514"
    assert args.provider == "anthropic"
    assert args.base_url == "https://custom.endpoint"


@pytest.mark.parametrize("subcommand", ["scan", "verify"])
def test_agent_parser_jev_modes_are_opt_in_and_exclusive(subcommand):
    parser = cli._build_agent_parser()
    defaults = parser.parse_args([subcommand, "."])
    assert defaults.dead_code_review == "llm"
    assert defaults.jev_precheck is False
    assert defaults.jev_judge is False

    for mode in ("llm", "jev", "jev-llm"):
        selected = parser.parse_args(
            [subcommand, ".", "--dead-code-review", mode]
        )
        assert selected.dead_code_review == mode

    judge = parser.parse_args([subcommand, ".", "--jev-judge"])
    assert judge.jev_judge is True
    assert judge.jev_precheck is False

    precheck = parser.parse_args([subcommand, ".", "--jev-precheck"])
    assert precheck.jev_precheck is True
    assert precheck.jev_judge is False

    with pytest.raises(SystemExit) as exc:
        parser.parse_args(
            [subcommand, ".", "--jev-judge", "--jev-precheck"]
        )
    assert exc.value.code == 2

    with pytest.raises(SystemExit) as exc:
        parser.parse_args(
            [subcommand, ".", "--dead-code-review", "jev", "--jev-judge"]
        )
    assert exc.value.code == 2


HIDDEN = ("security-quick", "watch", "status", "serve", "triage")


def test_agent_help_lists_fewer_commands_but_hidden_ones_still_parse():
    parser = cli._build_agent_parser()
    help_text = parser.format_help()
    listed = re.findall(r"^    ([a-z-]+)\b", help_text, flags=re.MULTILINE)
    usage = help_text.split("positional arguments:")[0]

    assert "usage: skylos agent [-h] COMMAND ..." in usage
    for name in HIDDEN:
        assert name not in listed
        assert name not in usage
    for name in ("scan", "audit", "security-deep", "verify", "pre-commit", "recap"):
        assert name in listed

    assert parser.parse_args(["security-quick", "."]).agent_cmd == "security-quick"
    assert parser.parse_args(["watch", ".", "--once"]).once is True
    assert parser.parse_args(["status", ".", "--format", "feed"]).format == "feed"
    assert parser.parse_args(["serve", ".", "--port", "1"]).port == 1
    triage = parser.parse_args(["triage", "dismiss", ".", "a1"])
    assert (triage.triage_cmd, triage.action_id) == ("dismiss", "a1")


def test_hidden_agent_subcommands_keep_their_own_help(capsys):
    parser = cli._build_agent_parser()

    with pytest.raises(SystemExit) as exc:
        parser.parse_args(["watch", "--help"])

    assert exc.value.code == 0
    assert "--interval" in capsys.readouterr().out


def test_skylos_commands_leaves_out_hidden_agent_commands():
    from rich.console import Console

    from skylos.ui.help import print_flat_commands

    console = Console(record=True, width=200, color_system=None)
    print_flat_commands(console)
    output = console.export_text()

    for name in HIDDEN:
        assert f"skylos agent {name}" not in output
    assert "Automation" not in output
    assert "skylos agent scan [path]" in output


def test_agent_verify_and_skylos_verify_help_lines_differ():
    from skylos.ui.help import COMMANDS, MORE_COMMANDS

    parser = cli._build_agent_parser()
    agent_help = " ".join(parser.format_help().split())
    assert "verify LLM review of unused-code findings (AI-code mistakes: skylos verify)" in agent_help

    by_name = {item["name"]: item["desc"] for item in COMMANDS}
    assert by_name["skylos agent verify <path>"] == "LLM review of unused-code findings"
    assert "AI-code mistakes, without an LLM" in by_name["skylos verify [path]"]
    assert dict(MORE_COMMANDS)["skylos verify [PATH]"].endswith("no LLM.")


def test_docs_listings_leave_out_hidden_agent_commands():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    listings = [
        root / "dictionary.md",
        root / "docs" / "ai-review.md",
        root / "docs" / "cli-output.md",
        root / ".claude" / "skills" / "skylos" / "references" / "cli.md",
        root / ".agents" / "skills" / "skylos" / "references" / "cli.md",
    ]
    for path in listings:
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8")
        assert "security-quick" not in text, path
        for name in ("watch", "status", "serve", "triage"):
            assert f"agent {name}" not in text, (path, name)
            assert f"|{name}|" not in text and f"|{name} " not in text, (path, name)
