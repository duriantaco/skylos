"""Check the bytes written by `skylos init` and the settings it reads back."""

from __future__ import annotations

from codecs import BOM_UTF8
from pathlib import Path

import pytest

from skylos.commands.init_cmd import _update_existing, run_init_command

try:
    import tomllib
except ImportError:
    import tomli as tomllib


_ROOT = Path(__file__).resolve().parents[1]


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


@pytest.fixture
def rust_project():
    return (_ROOT / "rust/pyproject.toml").read_text(encoding="utf-8")


def test_reset_preserves_mixed_endings_after_skylos(pyproject, rust_project):
    assert run_init_command() == 0
    template = pyproject.read_text(encoding="utf-8")
    start, table, end = rust_project.partition("[tool.maturin]")
    assert table
    start = start.replace("\n", "\r\n", 1)
    original = start + template + "\n\n" + table + end
    pyproject.write_bytes(original.encode())

    assert run_init_command() == 0
    written = pyproject.read_bytes()
    assert written.startswith((start + table + end).encode())
    assert b"[tool.skylos]\r\n" in written
    assert run_init_command() == 0
    assert pyproject.read_bytes() == written


def test_reset_respects_indented_and_commented_headers(pyproject, rust_project):
    skylos = (_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    skylos = skylos[skylos.index("[tool.skylos]") :].split("\n[", 1)[0]
    skylos = skylos.replace("[tool.skylos]", "[tool.skylos] # local settings")
    start, table, end = rust_project.partition("[tool.maturin]")
    assert table
    original = start + skylos + "\n\n  " + table + end
    pyproject.write_bytes(original.replace("\n", "\r\n").encode())

    assert run_init_command() == 0
    written = pyproject.read_bytes()
    assert written.startswith(
        (start + "  " + table + end).replace("\n", "\r\n").encode()
    )
    data = tomllib.loads(written.decode())
    prior = tomllib.loads(rust_project)
    assert data["project"] == prior["project"]
    assert data["tool"]["maturin"] == prior["tool"]["maturin"]


def test_reset_handles_documented_entrypoint_array(pyproject):
    docs = (_ROOT / "dictionary.md").read_text(encoding="utf-8")
    start = docs.index("[[tool.skylos.dead_code.entrypoints]]")
    example = docs[start : docs.index("```", start)]
    assert tomllib.loads(example)["tool"]["skylos"]["dead_code"]["entrypoints"]
    pyproject.write_bytes(BOM_UTF8 + example.replace("\n", "\r\n").encode())

    assert run_init_command() == 0
    written = pyproject.read_bytes()
    assert written.startswith(BOM_UTF8)
    data = tomllib.loads(written.decode("utf-8-sig"))
    assert data["tool"]["skylos"]["dead_code"]["entrypoints"] == []


def test_append_keeps_distinct_tool_namespace(pyproject):
    project = (_ROOT / "pyproject.toml").read_bytes()
    original = project.replace(b"[tool.skylos", b"[tool.skylos_extra")
    pyproject.write_bytes(original)
    assert run_init_command() == 0
    assert pyproject.read_bytes().startswith(original)


def test_append_keeps_an_intervening_save(pyproject, rust_project):
    prefix, table, settings = rust_project.partition("[tool.maturin]")
    assert table
    pyproject.write_bytes(prefix.encode())
    original = pyproject.read_bytes()
    with pyproject.open("ab") as writer:
        writer.write((table + settings).encode())

    _update_existing(pyproject, original)
    written = pyproject.read_bytes()
    assert written.startswith(rust_project.encode())
    assert tomllib.loads(written.decode())["tool"]["skylos"]["complexity"] == 10


def test_reset_refuses_to_overwrite_a_newer_file(pyproject, rust_project):
    pyproject.write_bytes((_ROOT / "pyproject.toml").read_bytes())
    original = pyproject.read_bytes()
    addition = rust_project[rust_project.index("[tool.maturin]") :].encode()
    with pyproject.open("ab") as writer:
        writer.write(addition)

    with pytest.raises(ValueError, match="changed during init"):
        _update_existing(pyproject, original)
    assert pyproject.read_bytes() == original + addition


def test_incomplete_config_is_left_untouched(pyproject, rust_project):
    partial = rust_project[: rust_project.index("]")].encode()
    pyproject.write_bytes(partial)
    assert run_init_command() != 0
    assert pyproject.read_bytes() == partial


def test_reset_preserves_comments_introducing_another_tool(pyproject, rust_project):
    start, table, settings = rust_project.partition("[tool.maturin]")
    assert table
    assert run_init_command() == 0
    template = pyproject.read_text(encoding="utf-8")
    description = tomllib.loads(rust_project)["project"]["description"]
    following = f"\n# {description}\n{table}{settings}"
    pyproject.write_bytes((start + template + "\n" + following).encode())

    assert run_init_command() == 0
    assert pyproject.read_bytes().startswith((start + following).encode())
