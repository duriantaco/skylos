"""Python source edits must preserve valid encodings and byte-order marks."""

from codecs import BOM_UTF8

import libcst as cst
import pytest

from skylos import cli
from skylos.commands.clean_cmd import run_clean_command
from skylos.remediation import codemods


@pytest.mark.parametrize(
    ("mode", "source"),
    [
        ([], "import os\n# Input data encoding: {}\nprint(1)\n"),
        ([], "# Header\nimport os\n# Input encoding: {}\nprint(1)\n"),
        (["--comment-out"], "import os  # old input encoding: {}\nprint(1)\n"),
    ],
)
@pytest.mark.parametrize("encoding", ["ascii", "utf-8"])
def test_clean_preserves_valid_python_when_a_comment_becomes_a_cookie(
    tmp_path, mode, source, encoding
):
    path = tmp_path / "app.py"
    before = BOM_UTF8 + source.format(encoding).encode("utf-8")
    compile(before, str(path), "exec")
    path.write_bytes(before)

    status = run_clean_command([str(tmp_path), "--apply", *mode])

    after = path.read_bytes()
    compile(after, str(path), "exec")
    if encoding == "ascii":
        assert status == 1
        assert after == before
    else:
        assert status == 0
        assert after.startswith(BOM_UTF8)
        assert after.count(BOM_UTF8) == 1
        assert after != before
        assert b"print(1)" in after
        assert not any(
            line.startswith(b"import os") for line in after[len(BOM_UTF8) :].splitlines()
        )


@pytest.mark.parametrize(
    ("edit", "name", "source"),
    [
        (cli.remove_unused_import, "os", "import os\n# encoding: ascii\n"),
        (cli.remove_unused_function, "old", "def old(): pass\n# encoding: ascii\n"),
        (cli.comment_out_unused_import, "os", "import os  # encoding: ascii\n"),
        (cli.comment_out_unused_function, "old", "def old(): pass  # encoding: ascii\n"),
    ],
)
def test_interactive_edit_refuses_to_write_a_conflicting_header(
    tmp_path, edit, name, source
):
    path = tmp_path / "sample.py"
    before = BOM_UTF8 + (source + "print(1)\n").replace("\n", "\r\n").encode("utf-8")
    compile(before, str(path), "exec")
    path.write_bytes(before)

    assert edit(path, name, 1, root_path=tmp_path) is False
    assert path.read_bytes() == before


@pytest.mark.parametrize(
    ("transform", "declaration", "name"),
    [
        (codemods.remove_unused_import_cst, b"import os", "os"),
        (codemods.remove_unused_function_cst, b"def old(): pass", "old"),
        (codemods.remove_unused_class_cst, b"class Old: pass", "Old"),
        (codemods.remove_unused_variable_cst, b"unused = 1", "unused"),
    ],
)
@pytest.mark.parametrize("prefix", [b"", BOM_UTF8])
def test_remove_helpers_still_accept_encoded_python(transform, declaration, name, prefix):
    source = prefix + declaration + b"\nprint(1)\n"
    text, changed = transform(source, name, 1)
    assert changed is True
    assert text.encode("utf-8") == prefix + b"print(1)\n"


def test_removal_respects_the_declared_encoding_of_byte_input():
    source = b"# coding: cp1252\nimport os\nprint('caf\xe9')\n"
    text, changed = codemods.remove_unused_import_cst(source, "os", 2)
    assert changed is True
    assert text == "# coding: cp1252\nprint('café')\n"


def test_byte_input_with_a_conflicting_encoding_is_rejected():
    source = BOM_UTF8 + b"# coding: latin-1\nimport os\n"
    with pytest.raises(SyntaxError):
        codemods.remove_unused_import_cst(source, "os", 2)


def test_edit_keeps_an_embedded_mark_in_a_string():
    source = "\ufeffimport os\nprint('a\ufeffb')\n"
    text, changed = codemods.remove_unused_import_cst(source, "os", 1)
    assert changed is True
    assert text == "\ufeffprint('a\ufeffb')\n"


@pytest.mark.parametrize(
    "source", ["\ufeff\ufeffimport os\n", BOM_UTF8 * 2 + b"import os\n"]
)
def test_double_signature_is_not_silently_normalized_on_a_miss(source):
    with pytest.raises(cst.ParserSyntaxError):
        codemods.remove_unused_import_cst(source, "sys", 1)
