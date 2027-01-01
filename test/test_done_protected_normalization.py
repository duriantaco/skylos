"""Protected paths must identify the same files as Git."""

import json

from skylos.done.config import parse_done_config
from skylos.done.protected_paths import normalize_protected_entry
from test.test_done_graph_state import check, done_receipt, flagged_paths, repo, write


def test_git_paths_match_after_normalization(tmp_path, capsys):
    settings = (
        "[tool.skylos.done]\n"
        'protected_paths = ["refs/./valid.json", "./refs/valid.json"]\n'
        'protected_paths_file = "ci/./names.txt"\n'
        'max_protected_paths = 4\n'
    )
    repo(
        tmp_path,
        {
            "pyproject.toml": settings,
            "ci/names.txt": "data/./ledger.json\r\ngolden//\r\n space  name.txt\r\n",
        },
    )
    write(tmp_path, {"space  name.txt": "unrelated", "golden.json": "unrelated"})
    clean = done_receipt(tmp_path, capsys)
    assert check(clean, "gate_tampering")["status"] == "pass"
    assert clean["protected_paths"]["complete"]
    assert clean["protected_paths"]["effective"] == 4
    assert clean["protected_paths"]["manifest_file"] == "ci/names.txt"

    edits = {
        "refs/valid.json": "{}",
        "data/ledger.json": "{}",
        "golden/example.json": "{}",
        " space  name.txt": "changed",
        "ci/names.txt": "",
    }
    write(tmp_path, edits)
    changed = done_receipt(tmp_path, capsys)
    assert check(changed, "gate_tampering")["status"] == "fail"
    assert flagged_paths(changed) == sorted(edits)


def test_literal_manifest_names_keep_spaces():
    assert normalize_protected_entry(" dir /file ", allow_globs=False) == " dir /file "


def test_invalid_manifest_entries_cannot_be_reinterpreted_as_other_names(
    tmp_path, capsys
):
    settings = '[tool.skylos.done]\nprotected_paths_file = "names.txt"\n'
    invalid = ["data\\a", ".", "./", "/", "a/../b", "a\tb", "a\vb", "a\u2028b"]
    repo(tmp_path, {"pyproject.toml": settings, "names.txt": "\n".join(invalid)})
    write(tmp_path, {"data/a": "new", "a": "new", "b": "new"})
    receipt = done_receipt(tmp_path, capsys)
    assert check(receipt, "gate_tampering")["status"] == "incomplete"
    assert receipt["protected_paths"]["invalid"] == len(invalid)


def test_inline_control_characters_are_invalid_before_trimming():
    paths = ["\tleading", "trailing\n", "embedded\rreturn", "good"]
    config = parse_done_config(
        f"[tool.skylos.done]\nprotected_paths = {json.dumps(paths)}"
    )
    assert config.protected_paths == ("good",)
    assert not config.protected_paths_state.complete
    assert config.protected_paths_state.invalid_count == 3


def test_ignored_runtime_file_cannot_be_a_protected_manifest(tmp_path, capsys):
    settings = '[tool.skylos.done]\nprotected_paths_file = ".skylos/./cache/names"\n'
    repo(tmp_path, {"pyproject.toml": settings, ".skylos/cache/names": "data/a\n"})
    write(tmp_path, {"other": "new"})
    receipt = done_receipt(tmp_path, capsys)
    assert check(receipt, "gate_tampering")["status"] == "incomplete"
    assert any("runtime" in reason for reason in receipt["protected_paths"]["reasons"])
