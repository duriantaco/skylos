"""The Stop hook applies the committed protected-path policy to session snapshots."""

import pytest

from skylos.cicd import policy
from skylos.done import engine, session
from skylos.done.base import DoneError
from skylos.done.config import load_done_config
from skylos.done.receipt import build_receipt, validate_receipt
from test.test_done_graph_state import check, repo
from test.test_done_hook import _hook, _latest
from test.test_done_session import _git, _write


def test_invalid_committed_config_blocks_stop_without_running_tests(tmp_path):
    root = repo(tmp_path, {"skylos.toml": "[done\n"})
    _hook(root, "session-start")
    code, output = _hook(root, "stop")
    assert code == 0
    assert output["decision"] == "block"
    receipt = _latest(root)
    assert receipt["verdict"] == "incomplete"
    assert receipt["protected_paths"]["complete"] is False
    assert check(receipt, "gate_tampering")["status"] == "incomplete"
    assert check(receipt, "tests_pass")["evidence"]["summary"] == engine.WAITING_SUMMARY


def _manifest_repo(root):
    return repo(
        root,
        {
            "skylos.toml": (
                '[done]\nprotected_paths_file = "ci/paths.txt"\n'
                '[done.checks]\ntests_pass = "off"\n'
            ),
            "ci/paths.txt": "data/ledger.json\n" * 100,
            "data/ledger.json": "{}\n",
        },
    )


def test_session_verifies_large_tracked_manifest_even_with_dirty_files(
    tmp_path, monkeypatch
):
    root = _manifest_repo(tmp_path)
    monkeypatch.setattr(session, "MAX_SNAPSHOT_BYTES", 1024)
    session.capture_session(root, "qa")
    _write(root, "notes.txt", "ordinary edit\n")
    result = engine.run(root, session_id="qa", run_tests=False)
    assert result.verdict == "pass"
    _write(root, "data/ledger.json", '{"amount": 4}\n')
    receipt = build_receipt(engine.run(root, session_id="qa", run_tests=False))
    assert validate_receipt(receipt) == []
    assert receipt["verdict"] == "fail"
    assert check(receipt, "gate_tampering")["findings"][0]["file"] == "data/ledger.json"


def test_session_rejects_large_manifest_edit_even_when_index_hides_it(
    tmp_path, monkeypatch
):
    root = _manifest_repo(tmp_path)
    monkeypatch.setattr(session, "MAX_SNAPSHOT_BYTES", 1024)
    monkeypatch.setattr(session, "MAX_FILE_BYTES", 512)
    _write(root, "notes.txt", "prior work\n")
    session.capture_session(root, "qa")
    comparison = session.open_session_comparison(root, "qa")
    _git(root, "update-index", "--assume-unchanged", "ci/paths.txt")
    _write(root, "ci/paths.txt", "data/edited.json\n" * 100)
    with pytest.raises(DoneError, match="changed session file"):
        session.assert_session_unchanged(comparison)
    _, response = _hook(root, "stop", session="qa")
    assert "no passing receipt" in response["systemMessage"]
    assert _latest(root)["verdict"] == "incomplete"


def test_session_manifest_is_bound_to_verified_configuration_revision(tmp_path):
    root = _manifest_repo(tmp_path)
    record = session.capture_session(root, "qa")
    _write(root, "ci/paths.txt", "other.txt\n")
    _git(root, "add", "ci/paths.txt")
    _git(root, "commit", "-qm", "replace manifest")
    comparison = session.open_session_comparison(root, "qa")
    trusted = load_done_config(comparison)
    current = load_done_config(comparison, sha=comparison.head_sha)
    assert trusted.digest() == record["config_digest"] != current.digest()
    assert trusted.match_protected_path("data/ledger.json")
    assert current.match_protected_path("data/ledger.json") is None
    assert current.match_protected_path("other.txt")


def test_stop_reads_manifest_once_per_hook(tmp_path, monkeypatch):
    root = _manifest_repo(tmp_path)
    read_blob = policy.read_base_blob
    reads = []

    def observe(context, commit, relative, **options):
        data = read_blob(context, commit, relative, **options)
        if relative == "ci/paths.txt":
            reads.append(commit)
        return data

    monkeypatch.setattr(policy, "read_base_blob", observe)
    head = _git(root, "rev-parse", "HEAD")
    _hook(root, "session-start")
    assert reads == [head]
    _write(root, "data/ledger.json", '{"amount": 4}\n')
    _hook(root, "stop")
    assert _latest(root)["verdict"] == "fail"
    assert reads == [head, head]


def test_manifest_size_allowance_does_not_apply_to_other_files(tmp_path, monkeypatch):
    root = _manifest_repo(tmp_path)
    _write(root, "other.txt", "unrelated\n" * 200)
    _git(root, "add", "other.txt")
    _git(root, "commit", "-qm", "unrelated file")
    monkeypatch.setattr(session, "MAX_SNAPSHOT_BYTES", 1024)
    with pytest.raises(DoneError, match="cannot safely snapshot other.txt"):
        session.capture_session(root, "qa")
