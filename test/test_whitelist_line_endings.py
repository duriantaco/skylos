"""Check the bytes written by skylos whitelist and the settings it reads back."""

from codecs import BOM_UTF8

import pytest

from skylos.commands.whitelist_cmd import run_whitelist_command
from skylos.config import load_config


@pytest.fixture
def pyproject(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".git").mkdir()
    return tmp_path / "pyproject.toml"


def test_lf_file_stays_lf_when_adding_documented_reason(pyproject):
    original = b'[project]\nname = "x"\n'
    pyproject.write_bytes(original)
    assert run_whitelist_command(["handle_*", "--reason", "Called via getattr"]) == 0
    assert pyproject.read_bytes() == (
        original
        + b'\n[tool.skylos.whitelist.documented]\n"handle_*" = "Called via getattr"\n'
    )
    assert load_config(pyproject)["whitelist_documented"] == {
        "handle_*": "Called via getattr"
    }


def test_crlf_file_stays_crlf_when_adding_documented_reason(pyproject):
    header = b'[project]\r\nname = "x"\r\n\r\n[tool.skylos.whitelist.documented]\r\n'
    existing = b'"old" = "why"\r\n'
    pyproject.write_bytes(header + existing)
    assert run_whitelist_command(["handle_*", "--reason", "Called via getattr"]) == 0
    assert pyproject.read_bytes() == (
        header + b'"handle_*" = "Called via getattr"\r\n' + existing
    )
    assert load_config(pyproject)["whitelist_documented"] == {
        "old": "why",
        "handle_*": "Called via getattr",
    }


def test_crlf_file_stays_crlf_when_adding_name_to_existing_list(pyproject):
    pyproject.write_bytes(
        b'[tool.skylos.whitelist]\r\nnames = [\r\n    "existing",\r\n]\r\n'
    )
    assert run_whitelist_command(["new_name"]) == 0
    assert pyproject.read_bytes() == (
        b'[tool.skylos.whitelist]\r\nnames = [\r\n    "new_name",\r\n    "existing",\r\n]\r\n'
    )
    assert load_config(pyproject)["whitelist"] == ["new_name", "existing"]


def test_lf_file_stays_lf_when_creating_names_block(pyproject):
    pyproject.write_bytes(b"[tool.skylos.whitelist]\n")
    assert run_whitelist_command(["new_name"]) == 0
    assert (
        pyproject.read_bytes()
        == b'[tool.skylos.whitelist]\nnames = [\n    "new_name",\n]\n'
    )
    assert load_config(pyproject)["whitelist"] == ["new_name"]


@pytest.mark.parametrize("prefix", [b"", BOM_UTF8], ids=["plain", "bom"])
def test_crlf_file_round_trips_through_add_and_show(pyproject, capsys, prefix):
    original = prefix + b'[project]\r\nname = "x"\r\n'
    pyproject.write_bytes(original)
    assert run_whitelist_command(["new_name"]) == 0
    expected = (
        original
        + b'\r\n[tool.skylos.whitelist]\r\nnames = [\r\n    "new_name",\r\n]\r\n'
    )
    assert pyproject.read_bytes() == expected

    capsys.readouterr()
    assert run_whitelist_command(["--show"]) == 0
    assert "new_name" in capsys.readouterr().out
    assert pyproject.read_bytes() == expected


@pytest.mark.parametrize(
    "original",
    [b"[project]", b'[project]\nname = "x"'],
    ids=["no-line-endings", "no-final-newline"],
)
def test_unterminated_file_uses_lf_for_new_section(pyproject, original):
    pyproject.write_bytes(original)
    assert run_whitelist_command(["new_name"]) == 0
    assert pyproject.read_bytes() == (
        original + b'\n[tool.skylos.whitelist]\nnames = [\n    "new_name",\n]\n'
    )
    assert load_config(pyproject)["whitelist"] == ["new_name"]


def test_mixed_endings_keep_existing_lines_and_use_first_ending_for_insert(pyproject):
    header = b'[project]\nname = "x"\r\n[tool.skylos.whitelist]\r\nnames = ['
    existing = b'\r\n    "existing",\r\n]\r\n'
    pyproject.write_bytes(header + existing)
    assert run_whitelist_command(["new_name"]) == 0
    assert pyproject.read_bytes() == header + b'\n    "new_name",' + existing
    assert load_config(pyproject)["whitelist"] == ["new_name", "existing"]
