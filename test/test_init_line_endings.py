"""Check the bytes written by `skylos init` and the settings it reads back."""

from __future__ import annotations

from codecs import BOM_UTF8

import pytest

from skylos.commands.init_cmd import run_init_command

try:
    import tomllib
except ImportError:
    import tomli as tomllib


@pytest.fixture
def pyproject(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return tmp_path / "pyproject.toml"


def test_lf_file_stays_lf_when_appending_config(pyproject):
    original = b'[project]\nname = "x"\n'
    pyproject.write_bytes(original)
    assert run_init_command() == 0
    written = pyproject.read_bytes()
    assert written.startswith(original)
    assert b"\r" not in written
    assert b"complexity = 10\n" in written
    data = tomllib.loads(written.decode("utf-8"))
    assert data["tool"]["skylos"]["complexity"] == 10


@pytest.mark.parametrize("prefix", [b"", BOM_UTF8], ids=["plain", "bom"])
@pytest.mark.parametrize("eol", [b"\n", b"\r\n"], ids=["lf", "crlf"])
def test_appending_follows_the_files_line_ending(pyproject, eol, prefix):
    original = prefix + b"[project]" + eol + b'name = "x"' + eol
    pyproject.write_bytes(original)
    assert run_init_command() == 0
    written = pyproject.read_bytes()
    assert written.startswith(original)
    assert written.startswith(prefix + b"[project]" + eol)
    assert written.endswith(eol)
    assert b"complexity = 10" + eol in written
    if eol == b"\r\n":
        assert written.count(b"\n") == written.count(b"\r\n")
    else:
        assert b"\r" not in written
    data = tomllib.loads(written.decode("utf-8-sig"))
    assert data["project"]["name"] == "x"
    assert data["tool"]["skylos"]["complexity"] == 10


@pytest.mark.parametrize("prefix", [b"", BOM_UTF8], ids=["plain", "bom"])
@pytest.mark.parametrize("eol", [b"\n", b"\r\n"], ids=["lf", "crlf"])
def test_resetting_config_keeps_the_files_line_ending(pyproject, eol, prefix):
    body = (
        prefix
        + b"[project]"
        + eol
        + b'name = "x"'
        + eol
        + eol
        + b"[tool.skylos]"
        + eol
        + b"complexity = 99"
        + eol
        + eol
        + b"[tool.other]"
        + eol
        + b"x = 1"
        + eol
    )
    pyproject.write_bytes(body)
    assert run_init_command() == 0
    written = pyproject.read_bytes()
    assert written.startswith(prefix + b"[project]" + eol)
    assert b"complexity = 99" not in written
    assert b"complexity = 10" + eol in written
    assert b"[tool.other]" + eol + b"x = 1" + eol + eol + b"[tool.skylos]" in written
    assert written.count(b"[tool.skylos]" + eol) == 1
    if eol == b"\r\n":
        assert written.count(b"\n") == written.count(b"\r\n")
    else:
        assert b"\r" not in written
    data = tomllib.loads(written.decode("utf-8-sig"))
    assert data["tool"]["other"]["x"] == 1
    assert data["tool"]["skylos"]["complexity"] == 10


def test_unterminated_file_uses_lf_for_new_section(pyproject):
    pyproject.write_bytes(b"[project]")
    assert run_init_command() == 0
    written = pyproject.read_bytes()
    assert written.startswith(b"[project]\n[tool.skylos]\n")
    assert b"\r" not in written


def test_mixed_endings_keep_existing_lines_and_use_first_ending_for_insert(pyproject):
    original = b'[project]\nname = "x"\r\n'
    pyproject.write_bytes(original)
    assert run_init_command() == 0
    written = pyproject.read_bytes()
    assert written.startswith(original)
    tail = written[len(original) :]
    assert b"[tool.skylos]\n" in tail
    assert b"\r" not in tail
