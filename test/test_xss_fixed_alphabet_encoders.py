"""RFC 4648 text (Base64, Base32, Base16) cannot carry markup, quotes, spaces
or a script scheme, so it is safe in element text, quoted attributes and URL
attributes, but not in script blocks, unquoted values or script URLs."""

import ast
import textwrap

import pytest

import skylos.rules.danger.danger_web.xss_flow as xss


def _d228_lines(source: str) -> list[int]:
    findings = []
    xss.scan(ast.parse(textwrap.dedent(source)), "app.py", findings)
    return sorted(f["line"] for f in findings if f["rule_id"] == "SKY-D228")


@pytest.mark.parametrize(
    "body",
    [
        (
            'encoded = base64.b64encode(Path(path).read_bytes()).decode("ascii")\n'
            "    return f'<audio src=\"data:audio/wav;base64,{encoded}\"></audio>'"
        ),
        "return f'<a href=\"{base64.urlsafe_b64encode(path).decode()}\">x</a>'",
        "return f\"<p>{str(base64.b32encode(path), 'utf-8')}</p>\"",
        "return f\"<p title='{base64.b16encode(path).decode(encoding='latin-1')}'>x</p>\"",
        (
            "return '<p><img src=\"data:image/png;base64,%s\"></p>' % "
            "base64.standard_b64encode(path).decode('utf_8', 'strict')"
        ),
        "return f'<p>{base64.b32hexencode(path).decode(errors=\"ignore\")}</p>'",
    ],
)
def test_encoded_text_in_text_attribute_or_url_is_quiet(body):
    source = (
        f"import base64\nfrom pathlib import Path\n\n\ndef view(path):\n    {body}\n"
    )
    assert _d228_lines(source) == []


def test_from_import_alias_of_an_encoder_is_recognised():
    source = """
        from base64 import urlsafe_b64encode as encode


        def view(data):
            return f'<a href="{encode(data).decode()}">x</a>'
    """
    assert _d228_lines(source) == []


@pytest.mark.parametrize(
    "expression",
    [
        "base64.b64encode(data, b'<>').decode()",
        "base64.b64encode(data, altchars=b'<>').decode()",
        "base64.b85encode(data).decode()",
        "base64.a85encode(data).decode()",
        "base64.b64encode(data).decode(codec)",
        "base64.b64encode(data).decode('utf-16')",
        "base64.b64encode(*data).decode()",
        "data.decode()",
        "str(base64.b64encode(data), errors='strict')",
    ],
)
def test_other_encoders_codecs_and_argument_shapes_still_report(expression):
    source = (
        "import base64\n\n\n"
        f"def view(data, codec):\n    return f'<p>{{{expression}}}</p>'\n"
    )
    assert _d228_lines(source) == [5]


def test_bytes_repr_without_a_codec_still_reports_in_a_single_quoted_attribute():
    source = """
        import base64


        def view(data):
            return f"<p class='{str(base64.b64encode(data))}'>x</p>"
    """
    assert _d228_lines(source) == [6]


@pytest.mark.parametrize(
    "template",
    [
        "<script>var token = {value};</script>",
        "<p class={value}>x</p>",
        '<p onclick="{value}">x</p>',
        '<script src="{value}"></script>',
    ],
)
def test_encoded_text_still_reports_where_it_could_be_code(template):
    html = template.format(value="{base64.b64encode(data).decode()}")
    source = f"import base64\n\n\ndef view(data):\n    return f'{html}'\n"
    assert _d228_lines(source) == [5]


def test_encoded_text_keeps_a_clean_input_clean():
    source = """
        import base64


        def view():
            return f"<script>var t = '{base64.b64encode(b'fixed').decode()}';</script>"
    """
    assert _d228_lines(source) == []


@pytest.mark.parametrize(
    "prelude",
    [
        (
            "class _Fake:\n    @staticmethod\n    def b64encode(data):\n        return data\n\n\n"
            "base64 = _Fake()\n"
        ),
        "base64.b64encode = lambda data: data\n",
    ],
)
def test_rebound_or_patched_encoder_is_not_trusted(prelude):
    source = (
        "import base64\n\n"
        + prelude
        + "\n\ndef view(data):\n    return f'<p>{base64.b64encode(data).decode()}</p>'\n"
    )
    lines = _d228_lines(source)
    assert len(lines) == 1
