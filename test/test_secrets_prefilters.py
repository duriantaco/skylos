import base64
import re

from skylos.rules import secrets
from skylos.rules.secret_decoding import (
    decode_provider_views,
    has_decode_candidate_hint,
)


def test_replaced_provider_patterns_still_use_their_flags_and_spans(monkeypatch):
    pattern = re.compile(r"record item #(?P<serial>[0-9]{4})", re.IGNORECASE)
    monkeypatch.setattr(secrets, "PROVIDER_PATTERNS", [("fixture_record", pattern)])
    source = "Public RECORD Item #7318\n"

    findings = secrets.scan_ctx({"relpath": "testdata/note.txt", "lines": [source]})

    assert [(item["provider"], item["col"], item["end_col"]) for item in findings] == [
        ("fixture_record", 7, len(source.rstrip("\n")))
    ]


def test_provider_prefilter_declines_references_to_numbered_groups():
    first = re.compile(r"(example)")
    second = re.compile(r"(note)\1")
    patterns = (("first", first), ("second", second))
    assert secrets._compile_provider_prefilter(patterns) is None


def test_short_padded_base64_candidate_keeps_original_offsets():
    record = b"metadata: public"
    encoded = base64.b64encode(record).decode()
    assert len(encoded) == 24
    assert encoded.endswith("==")
    assert has_decode_candidate_hint(encoded)

    result = decode_provider_views(
        f'"{encoded}"', provider_prefixes=("metadata:",), include_record_escapes=True
    )

    assert result.complete
    assert [(view.text, view.start, view.end) for view in result.views] == [
        (record.decode(), 1, 25)
    ]


def test_small_numeric_table_does_not_call_the_decoder(monkeypatch):
    def unexpected_decode(*args, **kwargs):
        raise AssertionError("a line without encoding syntax reached the decoder")

    monkeypatch.setattr(secrets, "decode_provider_views", unexpected_decode)

    context = {"relpath": "table.c", "lines": ["  {12, 32, 44, 51},\n"] * 12}
    assert secrets.scan_ctx(context) == []
