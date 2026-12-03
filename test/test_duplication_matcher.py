"""Exact CPD matching across repetitive inputs and optional native acceleration."""

from __future__ import annotations

from itertools import combinations

import pytest

from skylos.duplication import find_duplicates, matcher, tokenize_source
from skylos.duplication.matcher import DuplicationLimitExceeded


@pytest.fixture(params=["python", "rust"])
def backend(request, monkeypatch):
    if request.param == "python":
        monkeypatch.setattr(matcher, "_rust_find_duplicated_blocks", None)
    elif (
        matcher._rust_find_duplicated_blocks is None
        or matcher._rust_limit_error is None
    ):
        pytest.skip("CPD native extension is not installed")
    return request.param


def test_intra_file_matching_keeps_full_gap_when_preceding_tokens_match(backend):
    source = "function tick() {}\n" + "tick(); " * 45 + "\n" + "tick();\n" * 30
    tokenized = tokenize_source("tick.js", source)
    assert tokenized is not None

    result = find_duplicates([tokenized])

    assert result.used_rust == (backend == "rust")
    assert result.duplicated_lines["tick.js"] == set(range(2, 33))
    assert any(
        (block.start_a, block.end_a, block.start_b, block.end_b, block.tokens)
        == (3, 17, 18, 32, 60)
        for block in result.blocks
    )


def test_overlapping_occurrences_have_no_verified_counterpart(backend):
    tokenized = tokenize_source("noop.js", ";\n" * 164)
    assert tokenized is not None

    result = find_duplicates([tokenized], min_tokens=100, min_lines=10)

    assert result.used_rust == (backend == "rust")
    assert result.duplicated_lines == {}
    assert result.blocks == []


def test_more_than_64_copies_extend_beyond_seed_lines_and_keep_every_pair(backend):
    source = "\n".join(
        f"const value{index} = input * 42 + Math.round(17) - 0;" for index in range(12)
    )
    paths = [f"copy{index:02d}.js" for index in range(65)]
    files = []
    for path in paths:
        tokenized = tokenize_source(path, source)
        assert tokenized is not None
        files.append(tokenized)

    result = find_duplicates(files)

    assert result.used_rust == (backend == "rust")
    assert result.duplicated_lines == {path: set(range(1, 13)) for path in paths}
    assert [(block.file_a, block.file_b) for block in result.blocks] == list(
        combinations(paths, 2)
    )
    assert all(block.lines == 12 for block in result.blocks)


def test_hash_collision_does_not_credit_unverified_lines(monkeypatch):
    a = tokenize_source("a.js", "first();\nsecond();\n")
    b = tokenize_source("b.js", "three();\nfour();\n")
    assert a is not None and b is not None
    monkeypatch.setattr(matcher, "_rust_find_duplicated_blocks", None)
    monkeypatch.setattr(
        matcher,
        "_rolling_window_hashes",
        lambda ids, window: [0] * (len(ids) - window + 1),
    )

    result = find_duplicates([a, b], min_tokens=8, min_lines=2)

    assert result.duplicated_lines == {}
    assert result.blocks == []


def test_native_checks_two_token_windows_even_when_the_hashes_match():
    native = matcher._rust_find_duplicated_blocks
    if native is None or matcher._rust_limit_error is None:
        pytest.skip("CPD native extension is not installed")
    files = [([1, matcher._BASE + 3], [1, 2]), ([2, 3], [1, 2])]

    assert native(files, 2, 2) == []


@pytest.mark.parametrize(
    ("limit", "expected_error"),
    [
        ("_MAX_VERIFICATION_WORK", "candidate verification limit"),
        ("_MAX_BLOCK_PAIRS", "block pair limit"),
        ("_MAX_INDEX_TOKENS", "token index limit"),
    ],
)
def test_budget_exhaustion_is_explicit(backend, monkeypatch, limit, expected_error):
    a = tokenize_source("a.js", "first();\nsecond();\n")
    b = tokenize_source("b.js", "first();\nsecond();\n")
    assert a is not None and b is not None
    monkeypatch.setattr(matcher, limit, 0)

    with pytest.raises(DuplicationLimitExceeded, match=expected_error):
        find_duplicates([a, b], min_tokens=8, min_lines=2)


def test_native_without_checked_matcher_interface_uses_python(monkeypatch):
    a = tokenize_source("a.js", "first();\nsecond();\n")
    b = tokenize_source("b.js", "first();\nsecond();\n")
    assert a is not None and b is not None
    monkeypatch.setattr(
        matcher,
        "_rust_find_duplicated_blocks",
        lambda *_: pytest.fail("old native matcher called"),
    )
    monkeypatch.setattr(matcher, "_rust_limit_error", None)

    result = find_duplicates([a, b], min_tokens=8, min_lines=2)

    assert result.used_rust is False
    assert set(result.duplicated_lines) == {"a.js", "b.js"}
