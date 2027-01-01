"""Done applies project paths after its existing protection list."""

import json

import pytest

from skylos.done.config import (
    DEFAULT_PROTECTED_PATHS,
    parse_done_config,
)
from skylos.done.engine import run
from skylos.done.receipt import build_receipt, validate_receipt
from test.test_done_gate import PYPROJECT, _write
from test.test_done_graph_state import (
    check,
    done_receipt,
    flagged_paths,
    git,
    repo,
    write,
)


def test_extra_protected_paths_extend_defaults_and_use_the_effective_digest():
    patterns = [".skylos/", " ./golden/ ", r"data\ref.json", "golden/"]
    config = parse_done_config(
        PYPROJECT + f"extra_protected_paths = {json.dumps(patterns)}"
    )
    expected = (*DEFAULT_PROTECTED_PATHS, "golden/", "data/ref.json")
    assert config.protected_paths == expected
    assert not config.problems
    explicit = parse_done_config(
        PYPROJECT + f"protected_paths = {json.dumps(expected)}"
    )
    assert config.digest() == explicit.digest() != parse_done_config(PYPROJECT).digest()


@pytest.mark.parametrize(
    ("base", "expected"),
    [
        ([], ("ops/", "golden/")),
        (["ops/", "data/*.json"], ("ops/", "data/*.json", "golden/")),
    ],
)
def test_extra_protected_paths_follow_an_explicit_replacement(base, expected):
    config = parse_done_config(
        PYPROJECT
        + f"protected_paths = {json.dumps(base)}\n"
        + "extra_protected_paths = ['../escape', './ops/', 'golden/']"
    )
    assert config.protected_paths == expected
    assert len(config.problems) == 1 and "../escape" in config.problems[0]


@pytest.mark.parametrize("extra", ["'data/ref.json'", "['good/', 42]"])
@pytest.mark.parametrize("setting", ["", "protected_paths = ['ops/']\n"])
def test_invalid_extra_protected_paths_keep_existing_protection(setting, extra):
    original = parse_done_config(PYPROJECT + setting)
    config = parse_done_config(PYPROJECT + setting + f"extra_protected_paths = {extra}")
    assert config.protected_paths == original.protected_paths
    assert config.digest() != original.digest()
    assert not config.protected_paths_state.complete
    assert config.problems == ("extra_protected_paths must be a list of strings",)


def test_extra_protected_paths_share_one_limit_after_deduplication():
    limit = 100
    capacity = limit - len(DEFAULT_PROTECTED_PATHS)
    paths = [f"data/{i}" for i in range(capacity)]
    extras = [".skylos/", "./data/0", *paths, "data/0"]
    prefix = PYPROJECT + f"max_protected_paths = {limit}\n"
    exact = parse_done_config(prefix + f"extra_protected_paths = {json.dumps(extras)}")
    assert not exact.problems
    assert exact.protected_paths_state.complete
    assert exact.protected_paths == (*DEFAULT_PROTECTED_PATHS, *paths)
    extras.append("overflow")
    full = parse_done_config(prefix + f"extra_protected_paths = {json.dumps(extras)}")
    assert full.protected_paths == exact.protected_paths
    assert full.digest() != exact.digest()
    assert not full.protected_paths_state.complete
    assert full.protected_paths_state.omitted_paths == ("overflow",)
    assert len(full.problems) == 1 and str(limit) in full.problems[0]


def test_extra_protected_paths_cannot_displace_a_full_replacement_list():
    limit = 100
    base = [f"ops/{i}" for i in range(limit)]
    original = (
        PYPROJECT
        + f"max_protected_paths = {limit}\n"
        + f"protected_paths = {json.dumps(base)}\n"
    )
    config = parse_done_config(original + "extra_protected_paths = ['overflow']")
    assert config.protected_paths == tuple(base)
    assert config.digest() != parse_done_config(original).digest()
    assert not config.protected_paths_state.complete
    assert config.protected_paths_state.omitted_count == 1
    assert config.protected_paths_state.omitted_paths == ("overflow",)
    assert len(config.problems) == 1 and "extra_protected_paths" in config.problems[0]


def test_extra_protected_paths_from_base_block_edits_alongside_defaults(tmp_path):
    settings = (
        PYPROJECT
        + 'extra_protected_paths = ["data/ledger.json", "golden/", "refs/*.csv"]\n'
    )
    root = repo(tmp_path, {"pyproject.toml": settings})
    git(root, "switch", "-qc", "proposed-change")
    git(root, "branch", "-f", "main", "HEAD")
    _write(root, "pyproject.toml", PYPROJECT)
    for path in (
        "data/ledger.json",
        "data/other.json",
        "golden/new.txt",
        "refs/invoices.csv",
        ".codex/hooks.json",
    ):
        _write(root, path, "{}")
    receipt = build_receipt(run(root, base_ref="main", run_tests=False))
    assert validate_receipt(receipt) == []
    gate = next(c for c in receipt["checks"] if c["id"] == "gate_tampering")
    assert gate["status"] == "fail"
    assert gate["evidence"]["protected_paths"] == len(DEFAULT_PROTECTED_PATHS) + 3
    assert {f["file"] for f in gate["findings"]} == {
        ".codex/hooks.json",
        "data/ledger.json",
        "golden/new.txt",
        "pyproject.toml",
        "refs/invoices.csv",
    }


def test_extra_protected_paths_can_protect_notes_and_keep_defaults(tmp_path, capsys):
    settings = (
        '[tool.skylos.done]\nextra_protected_paths = [".skylos/graph/notes.json"]\n'
    )
    repo(tmp_path, {"pyproject.toml": settings})
    write(
        tmp_path,
        {
            ".skylos/graph/notes.json": "{}",
            ".skylos/graph/reviews/abc-def.json": "{}",
            ".skylos/rules/custom.yaml": "rules: []\n",
            ".codex/hooks.json": "{}",
        },
    )
    receipt = done_receipt(tmp_path, capsys)
    assert check(receipt, "gate_tampering")["status"] == "fail"
    assert flagged_paths(receipt) == [
        ".codex/hooks.json",
        ".skylos/graph/notes.json",
        ".skylos/rules/custom.yaml",
    ]
