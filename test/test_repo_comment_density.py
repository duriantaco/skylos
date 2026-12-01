import json
import sys
from pathlib import Path

import pytest

from skylos.analyzer import analyze
from skylos.cli import main
from skylos.rules.quality._comment_lines import comment_lines
from skylos.rules.quality.comment_density import RULE_ID, repository_comment_density


def _write(root, name, source):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    return path


def _findings(path, *, enable_quality=True, **kwargs):
    result = json.loads(
        analyze(
            str(path), enable_quality=enable_quality, grep_verify=False, **kwargs
        )
    )
    return [row for row in result.get("quality", []) if row["rule_id"] == RULE_ID]


def test_repository_reports_once_at_exact_threshold(tmp_path):
    _write(tmp_path, "pyproject.toml", "[tool.skylos]\n")
    _write(
        tmp_path,
        "src/main.py",
        '"""Describe the module."""  # Same line\n'
        'print("# a value")\nprint(2)\nprint(3)\nprint(4)\n\n',
    )
    _write(
        tmp_path,
        "web/main.ts",
        'console.log("/* a value */");\n'
        "console.log(2); // Note\n"
        "console.log(3);\nconsole.log(4);\nconsole.log(5);\n",
    )
    [finding] = _findings(tmp_path)
    assert finding["scope"] == "repository"
    assert Path(finding["file"]) == tmp_path
    assert finding["metadata"] == {
        "comment_docstring_lines": 2,
        "total_source_lines": 10,
        "percentage": 20.0,
        "threshold_percentage": 20,
        "complete": True,
    }


def test_ratio_weights_lines_rather_than_files(tmp_path):
    _write(tmp_path, "notes.py", "# First line\n# Second line\n")
    _write(tmp_path, "main.py", "print(1)\n" * 9)
    assert _findings(tmp_path) == []


def test_multiline_docstrings_and_comments_use_unique_nonblank_lines(tmp_path):
    python = _write(
        tmp_path,
        "main.py",
        '"""\nOverview.\n\n"""\n'
        'example = """\n# Part of the value\n"""\n'
        'async def f():\n    """Describe f."""  # Same line\n    return example\n',
    )
    javascript = _write(
        tmp_path,
        "main.js",
        "/* First line\n\n * Last line */\nconsole.log(1); // Inline\n",
    )
    finding = repository_comment_density([python, javascript], tmp_path)
    assert finding["metadata"]["comment_docstring_lines"] == 7
    assert finding["metadata"]["total_source_lines"] == 12


def test_repository_scope_and_exclusions(tmp_path, monkeypatch):
    _write(tmp_path, "pyproject.toml", "[tool.skylos]\n")
    path = _write(tmp_path, "src/main.py", "# Note\nprint(1)\n")
    _write(tmp_path, "generated/large.py", "print(1)\n" * 20)
    assert _findings(tmp_path) == []
    assert len(_findings(tmp_path, exclude_folders=["generated"])) == 1
    assert _findings(tmp_path, enable_quality=False) == []
    assert _findings(tmp_path, changed_files=[str(path)]) == []
    assert _findings(path) == []
    assert _findings(path.parent) == []
    monkeypatch.setenv("SKYLOS_DIFF_BASE", "HEAD")
    assert _findings(tmp_path, exclude_folders=["generated"]) == []


def test_global_ignore_applies_to_repository_finding(tmp_path):
    _write(tmp_path, "pyproject.toml", f'[tool.skylos]\nignore = ["{RULE_ID}"]\n')
    _write(tmp_path, "main.py", "# Note\nprint(1)\n")
    assert _findings(tmp_path) == []


def test_unclassifiable_lines_are_included_in_conservative_denominator(tmp_path):
    known = _write(tmp_path, "main.py", "# Note\nprint(1)\n")
    unknown = _write(tmp_path, "other.py", 'data = """unclosed\n# Uncertain\n')
    finding = repository_comment_density([known, unknown], tmp_path)
    assert finding["metadata"]["percentage"] == 25.0
    assert finding["metadata"]["complete"] is False
    assert "at least 25.0%" in finding["message"]
    assert repository_comment_density([known, tmp_path / "missing.py"], tmp_path) is None


@pytest.mark.parametrize(
    ("name", "source"),
    [
        ("sample.ts", 'const value = `// text`;\n// Note\n'),
        ("sample.go", 'package p\nvar value = `// text`\n// Note\n'),
        ("sample.rb", 'value = "# text"\n# Note\n'),
        ("sample.swift", 'let value = "// text"\n// Note\n'),
        ("sample.rs", 'const S: &str = r"/* text */";\n// Note\n'),
    ],
)
def test_non_python_comments_distinguish_strings(name, source):
    assert comment_lines(Path(name), source) == {source.count("\n")}


@pytest.mark.parametrize("extra_args", [[], ["--gate"]])
def test_concise_prints_one_advisory_without_failing(
    tmp_path, monkeypatch, capsys, extra_args
):
    _write(tmp_path, "main.py", "# Note\nprint(1)\n")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "skylos",
            str(tmp_path),
            "--select",
            RULE_ID,
            "--format",
            "concise",
            *extra_args,
        ],
    )
    assert main() is None
    output = capsys.readouterr().out
    assert output.count(RULE_ID) == 1
    assert "50.0%" in output


def test_default_terminal_shows_the_repository_advisory_once(tmp_path, monkeypatch, capsys):
    _write(tmp_path, "main.py", "# Note\nprint(1)\n")
    monkeypatch.setattr(sys, "argv", ["skylos", str(tmp_path), "--quality"])
    assert main() is None
    output = capsys.readouterr().out
    assert output.count(RULE_ID) == 1
    assert "50.0%" in output
