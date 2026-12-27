import json
from pathlib import Path

from skylos.api import _prepare_report_upload
from skylos.api._pr_eval_receipts import (
    behavior_drift_upload_receipt,
    change_map_upload_receipt,
    load_regression_replay_for_upload,
    pr_eval_upload_receipts,
    risk_passport_upload_receipt,
    risk_review_upload_receipt,
)


def _sample_replay() -> dict:
    return {
        "schema_version": 1,
        "head_sha": "a" * 40,
        "base_sha": "b" * 40,
        "merge_base_sha": "c" * 40,
        "pr_number": 42,
        "run_id": 1001,
        "run_attempt": 1,
        "skylos_version": "5.3.0",
        "plan_sha256": "1" * 64,
        "test": "tests/test_auth.py::test_denies_guest",
        "test_sha256": "2" * 64,
        "source_files": ["src/auth.py"],
        "expected_assertion": 19,
        "verdict": "DETECTED",
        "fixed": [{"status": "passed"}, {"status": "passed"}],
        "restored": [
            {"status": "assertion_failed", "line": 19},
            {"status": "assertion_failed", "line": 19},
        ],
    }


def test_change_map_upload_receipt_strips_source_code_and_bounds():
    raw = {
        "change_map": {
            "schema_version": 1,
            "base_commit": "a" * 40,
            "read_first": ["src/auth.py::check_role"],
            "flagged": ["src/auth.py::check_role"],
            "symbols": [
                {
                    "id": "src/auth.py::check_role",
                    "file": "src/auth.py",
                    "name": "check_role",
                    "kind": "function",
                    "status": "modified",
                    "is_test": False,
                    "risk": 8,
                    "reasons": ["security check removed"],
                    "verdict": "changed",
                    "review": "read_first",
                    "reach": 12,
                    "lines_changed": 9,
                    "signature_change": "breaking",
                    "callers_not_updated": [{"name": "api.view"}],
                    "breaking_callers": [{"name": "api.view"}],
                    "security_removed": ["require_admin"],
                    "before": {"code": "SECRET_SOURCE_BEFORE"},
                    "after": {"code": "SECRET_SOURCE_AFTER"},
                },
                {
                    "id": "tests/test_auth.py::test_role",
                    "file": "tests/test_auth.py",
                    "name": "test_role",
                    "is_test": True,
                    "risk": 1,
                },
            ],
            "review": {
                "counts": {"read_first": 1, "read": 0, "skim": 0, "skip": 0},
                "lines": {"read_first": 9, "read": 0, "skim": 0, "skip": 0},
                "total": 1,
                "total_lines": 9,
                "test_edits": {
                    "check_role": [{"file": "tests/test_auth.py", "line": 14}]
                },
            },
            "coverage": {
                "languages": ["Python"],
                "mapped": ["src/auth.py"],
                "unparsed": [],
                "not_mapped": [],
                "reach_is_lower_bound": False,
            },
        }
    }

    receipt = change_map_upload_receipt(raw)
    assert receipt is not None
    serialized = json.dumps(receipt)
    assert "SECRET_SOURCE_BEFORE" not in serialized
    assert "SECRET_SOURCE_AFTER" not in serialized
    assert len(receipt["symbols"]) == 1
    sym = receipt["symbols"][0]
    assert sym["breaking_callers_count"] == 1
    assert sym["callers_not_updated_count"] == 1
    assert sym["security_removed"] == ["require_admin"]
    assert receipt["test_edits"] == [
        {"symbol": "check_role", "count": 1, "files": ["tests/test_auth.py"]}
    ]


def test_risk_review_and_passport_and_behavior_drift_receipts():
    raw = {
        "risk_review": {
            "approval": {
                "schema": "skylos.approval/v1",
                "verdict": "needs_human_approval",
                "passed": False,
                "eligible": False,
                "complete": True,
                "needs_human_approval": ["tests_weakened", "auth_removed"],
                "classes_checked": ["tests_weakened", "auth_removed"],
                "classes_incomplete": [],
                "classes_disabled": [],
                "vetoes": [
                    {
                        "class": "tests_weakened",
                        "rule_id": "SKY-A110",
                        "file": "tests/test_auth.py",
                        "line": 12,
                        "reason": "deleted test test_admin_only",
                    }
                ],
                "advisories": [],
                "diff": {"files": 4, "lines": 120},
                "base": "b" * 40,
                "head": "a" * 40,
                "head_dirty": False,
                "human_approval": None,
            }
        },
        "risk_passport": {
            "recommendation": "BLOCK",
            "ai_authored_files": 2,
            "declared_agent_files": 1,
            "agent_associated_files": 3,
            "ai_agents": ["claude-code"],
            "provenance_confidence": "high",
            "changed_line_evidence": {"proven": 2, "likely": 1, "speculative": 0},
            "high_risk_ai_files": ["src/auth.py"],
            "high_risk_agent_associated_files": ["src/auth.py"],
            "security_controls_weakened": ["auth_decorator"],
            "missing_llm_guardrails": [],
            "reasons": ["Changed-line security regression: auth_decorator"],
            "warnings": [],
        },
        "behavior_drift": {
            "schema": "skylos.python-history.v1",
            "status": "difference",
            "base": "b" * 40,
            "head": "a" * 40,
            "summary": {
                "accepted": 2,
                "rejected": 1,
                "unpaired_or_unsupported": 0,
                "body_results": {"different": 1, "equivalent": 2},
            },
            "declarations": [
                {
                    "path": "src/auth.py",
                    "name": "check_role",
                    "binding": "rejected",
                    "reason": "removed required parameter",
                }
            ],
            "behavior": {
                "comparisons": [
                    {
                        "file": "src/auth.py",
                        "symbol": "check_role",
                        "status": "different",
                        "differences": [{"kind": "return_value"}],
                    }
                ]
            },
        },
        "regression_replay": _sample_replay(),
    }

    rr = risk_review_upload_receipt(raw)
    assert rr is not None
    assert rr["verdict"] == "needs_human_approval"
    assert rr["diff"] == {"files": 4, "lines": 120}
    assert rr["vetoes"][0]["rule_id"] == "SKY-A110"

    rp = risk_passport_upload_receipt(raw)
    assert rp is not None
    assert rp["recommendation"] == "BLOCK"
    assert rp["changed_line_evidence"]["proven"] == 2

    bd = behavior_drift_upload_receipt(raw)
    assert bd is not None
    assert bd["status"] == "difference"
    assert len(bd["differences"]) == 2

    all_receipts = pr_eval_upload_receipts(raw)
    assert set(all_receipts.keys()) == {
        "risk_review",
        "risk_passport",
        "behavior_drift",
        "regression_replay",
    }


def test_load_regression_replay_for_upload_validates_and_rejects_bad(tmp_path: Path):
    good = tmp_path / "replay.json"
    good.write_text(json.dumps(_sample_replay()), encoding="utf-8")
    loaded, error = load_regression_replay_for_upload(good)
    assert error is None
    assert loaded is not None
    assert loaded["verdict"] == "DETECTED"

    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"schema_version": 1, "verdict": "DETECTED"}), encoding="utf-8")
    loaded_bad, err_bad = load_regression_replay_for_upload(bad)
    assert loaded_bad is None
    assert err_bad is not None


def test_prepare_report_upload_omits_pr_eval_keys_when_absent(tmp_path: Path):
    result = {
        "analysis_summary": {"scanned_checks": ["security"]},
        "danger": [],
        "quality": [],
        "unused_functions": [],
    }
    prepared = _prepare_report_upload(result, analyzer_owned=True)
    for key in ("change_map", "risk_review", "risk_passport", "behavior_drift", "regression_replay"):
        assert key not in prepared.metadata
        assert key not in prepared.core_payload

    result["regression_replay"] = _sample_replay()
    prepared_with = _prepare_report_upload(result, analyzer_owned=True)
    assert prepared_with.metadata["regression_replay"]["verdict"] == "DETECTED"
    assert prepared_with.core_payload["regression_replay"]["verdict"] == "DETECTED"


def test_attach_static_pr_eval_receipts_guards_invalid_or_identical_shas(tmp_path: Path):
    from skylos.api._pr_eval_receipts import attach_static_pr_eval_receipts

    result: dict = {}
    attach_static_pr_eval_receipts(
        result, str(tmp_path), root=tmp_path, base_sha="not-a-sha", commit="a" * 40
    )
    assert result == {}

    same = "a" * 40
    attach_static_pr_eval_receipts(
        result, str(tmp_path), root=tmp_path, base_sha=same, commit=same
    )
    assert result == {}


def test_attach_branch_pr_eval_receipts_collects_on_feature_branch(tmp_path: Path):
    import subprocess

    from skylos.api._pr_eval_receipts import attach_branch_pr_eval_receipts

    repo = tmp_path / "repo"
    repo.mkdir()
    git = lambda *args: subprocess.check_call(
        ["git", *args], cwd=repo, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    git("init", "-b", "main")
    git("config", "user.name", "Test")
    git("config", "user.email", "test@example.com")
    (repo / "app.py").write_text("def greet(name: str) -> str:\n    return f'hi {name}'\n", encoding="utf-8")
    git("add", "-A")
    git("commit", "-m", "base")

    main_result: dict = {"danger": [], "secrets": [], "quality": []}
    attach_branch_pr_eval_receipts(main_result, repo)
    assert "change_map" not in main_result
    assert "risk_review" not in main_result

    git("checkout", "-b", "feat/branch")
    (repo / "app.py").write_text(
        "def greet(name: str, excited: bool = False) -> str:\n    return f'hi {name}' + ('!' if excited else '')\n",
        encoding="utf-8",
    )
    git("add", "-A")
    git("commit", "-m", "feat")

    branch_result: dict = {"danger": [], "secrets": [], "quality": []}
    attach_branch_pr_eval_receipts(branch_result, repo)
    assert "change_map" in branch_result
    assert "risk_review" in branch_result
    assert "risk_passport" in branch_result
    assert "behavior_drift" in branch_result
