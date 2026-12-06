import pytest

from test.test_namespace_write_boundaries import _scan

SOURCE = """\
import base64
import html
from importlib import import_module as load_module
from types import SimpleNamespace
from typing import Final

NOTE_ATTR: Final[str] = '_preview_note'

def load_preview_backend():
    return load_module('image_backend.pixels')

def load_preview_options():
    return __import__('image_backend.options', fromlist=['Options'])

def copy_options(options, error):
    setattr(error, NOTE_ATTR, 'preview')
    result = SimpleNamespace(**vars(options))
    fields = frozenset(vars(result))
    return {**vars(result)}, fields

def render(mime_type, image_bytes):
    image_data = base64.b64encode(image_bytes).decode('utf-8')
    return (
        '<section><h2>Preview</h2>'
        f'<img src="data:{html.escape(mime_type, quote=True)};base64,'
        f'{html.escape(image_data, quote=True)}">'
        '</section>'
    )
"""


def _warnings(findings):
    return [
        (row["rule_id"], row["symbol"], row["line"], row["severity"])
        for row in findings
    ]


def test_literal_namespace_effects_preserve_escaped_raster_preview(tmp_path, monkeypatch):
    source = SOURCE + """
def caption(label):
    return f'<p>{label}</p>'

def link(target):
    return f'<a href="{html.escape(target, quote=True)}">Preview</a>'
"""
    raw, listed, _ = _scan(tmp_path, monkeypatch, source)
    expected = [
        ("SKY-D228", "caption", 31, "MEDIUM"),
        ("SKY-D228", "link", 34, "HIGH"),
    ]
    assert _warnings(raw) == _warnings(listed) == expected


@pytest.mark.parametrize(
    ("original", "replacement"),
    [
        ("'image_backend.pixels'", "backend_name()"),
        ("NOTE_ATTR: Final[str] = '_preview_note'", "NOTE_ATTR = config.note_field"),
        ("frozenset(vars(result))", "observe(vars(result))"),
        ("mime_type, quote=True", "mime_type, quote=False"),
    ],
    ids=["unknown-import", "unknown-key", "escaping-mapping", "unescaped-quotes"],
)
def test_raster_preview_requires_each_safety_fact(
    tmp_path, monkeypatch, original, replacement
):
    source = SOURCE.replace(original, replacement, 1)
    assert source != SOURCE
    raw, listed, _ = _scan(tmp_path, monkeypatch, source)
    assert _warnings(raw) == _warnings(listed) == [
        ("SKY-D228", "render", 23, "HIGH")
    ]


def test_literal_namespace_proof_requires_the_stdlib_provider(tmp_path, monkeypatch):
    raw, listed, _ = _scan(
        tmp_path, monkeypatch, SOURCE, providers=(("html.py", "escape = repr\n"),)
    )
    assert _warnings(raw) == _warnings(listed) == [
        ("SKY-D228", "render", 23, "HIGH")
    ]
