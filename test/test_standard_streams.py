import io
import sys

import pytest

from skylos.core.standard_streams import prepare_standard_streams


def _stream(encoding, errors="strict", data=b""):
    return io.TextIOWrapper(io.BytesIO(data), encoding=encoding, errors=errors)


@pytest.fixture(autouse=True)
def no_override(monkeypatch):
    monkeypatch.delenv("PYTHONIOENCODING", raising=False)


@pytest.mark.parametrize("errors", ["strict", "surrogateescape"])
@pytest.mark.parametrize("encoding", ["cp1252", "cp936", "cp950"])
def test_output_falls_back_to_plain_text(monkeypatch, encoding, errors):
    stdout = _stream(encoding, errors)
    monkeypatch.setattr(sys, "stdout", stdout)
    prepare_standard_streams()
    print("\u2713 done \U0001f680", end="", flush=True)
    assert stdout.buffer.getvalue() == b"OK done ?"


def test_utf8_and_chosen_settings_are_left_alone(monkeypatch):
    for encoding, errors in (("utf-8", "strict"), ("cp950", "backslashreplace")):
        stdout = _stream(encoding, errors)
        monkeypatch.setattr(sys, "stdout", stdout)
        prepare_standard_streams()
        assert (stdout.encoding, stdout.errors) == (encoding, errors)


def test_piped_input_is_utf8_unless_the_user_chose_an_encoding(monkeypatch):
    data = "\u5c08\u6848".encode("utf-8")
    monkeypatch.setattr(sys, "stdin", _stream("cp950", "surrogateescape", data))
    prepare_standard_streams()
    assert sys.stdin.read() == "\u5c08\u6848"

    monkeypatch.setenv("PYTHONIOENCODING", "cp950")
    monkeypatch.setattr(sys, "stdin", _stream("cp950"))
    prepare_standard_streams()
    assert sys.stdin.encoding == "cp950"


def test_missing_streams_are_ignored(monkeypatch):
    monkeypatch.setattr(sys, "stdin", None)
    monkeypatch.setattr(sys, "stdout", None)
    prepare_standard_streams()
