"""Bounded validation and file loader for advisory regression replay uploads."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from skylos.core.safe_cache_io import read_text_no_symlink

_MAX_REPLAY_BYTES = 1_000_000
_FULL_SHA40_RE = re.compile(r"[0-9a-f]{40}")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_SEMVER_RE = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
_PATH_SEG_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

_REPLAY_FIELDS = frozenset(
    {
        "schema_version",
        "head_sha",
        "base_sha",
        "merge_base_sha",
        "pr_number",
        "run_id",
        "run_attempt",
        "skylos_version",
        "plan_sha256",
        "test",
        "test_sha256",
        "source_files",
        "expected_assertion",
        "verdict",
        "fixed",
        "restored",
    }
)
_REPLAY_VERDICTS = frozenset(
    {
        "DETECTED",
        "BUG_SURVIVED",
        "REFERENCE_FAILED",
        "UNEXPECTED_ASSERTION",
        "INCONCLUSIVE",
    }
)
_ATTEMPT_KEY_STATUS = "status"


def _positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _valid_python_relpath(value: Any) -> bool:
    if not isinstance(value, str) or len(value) > 240 or not value.endswith(".py"):
        return False
    return all(_PATH_SEG_RE.fullmatch(seg) for seg in value.split("/"))


def _valid_source_py_path(value: Any) -> bool:
    if not _valid_python_relpath(value):
        return False
    base = value.rsplit("/", 1)[-1]
    return base != "conftest.py" and not base.startswith("test_") and not base.endswith("_test.py")


def _valid_one_attempt(item: Any) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    status = item.get(_ATTEMPT_KEY_STATUS)
    if status == "assertion_failed" and len(item) == 2:
        line = item.get("line")
        if _positive_int(line) and line <= 10_000_000:
            return {_ATTEMPT_KEY_STATUS: status, "line": line}
        return None
    if status in ("passed", "inconclusive") and len(item) == 1:
        return {_ATTEMPT_KEY_STATUS: status}
    return None


def _valid_replay_attempts(value: Any) -> list[dict[str, Any]] | None:
    if not isinstance(value, list) or len(value) not in (0, 2):
        return None
    parsed = [_valid_one_attempt(item) for item in value]
    if any(entry is None for entry in parsed):
        return None
    return [entry for entry in parsed if entry is not None]


def _matches_re(value: Any, pattern: re.Pattern[str], *, max_len: int | None = None) -> bool:
    if not isinstance(value, str):
        return False
    if max_len is not None and len(value) > max_len:
        return False
    return pattern.fullmatch(value) is not None


def _valid_replay_header(raw: dict[str, Any]) -> bool:
    shas_ok = all(_matches_re(raw.get(k), _FULL_SHA40_RE) for k in ("head_sha", "base_sha", "merge_base_sha"))
    ints_ok = all(_positive_int(raw.get(k)) for k in ("pr_number", "run_id", "run_attempt"))
    meta_ok = _matches_re(raw.get("skylos_version"), _SEMVER_RE, max_len=32) and _matches_re(
        raw.get("plan_sha256"), _SHA256_RE
    )
    return raw.get("schema_version") == 1 and shas_ok and ints_ok and meta_ok


def _valid_test_node(value: Any) -> tuple[str, str] | None:
    if (
        not isinstance(value, str)
        or len(value) > 512
        or _CONTROL_RE.search(value) is not None
        or "::" not in value
    ):
        return None
    test_file, _, test_member = value.partition("::")
    if not _valid_python_relpath(test_file) or not test_member:
        return None
    return value, test_file


def _valid_source_list(sources: Any, test_file: str) -> list[str] | None:
    if not isinstance(sources, list) or not (1 <= len(sources) <= 5):
        return None
    if len(set(sources)) != len(sources) or test_file in sources:
        return None
    return list(sources) if all(_valid_source_py_path(p) for p in sources) else None


def _valid_replay_targets(raw: dict[str, Any]) -> tuple[str, list[str]] | None:
    test_sha = raw.get("test_sha256")
    expected = raw.get("expected_assertion")
    parsed_node = _valid_test_node(raw.get("test"))
    if parsed_node is None:
        return None
    if test_sha is not None and not _matches_re(test_sha, _SHA256_RE):
        return None
    if expected is not None and not (_positive_int(expected) and expected <= 10_000_000):
        return None
    test_node, test_file = parsed_node
    sources = _valid_source_list(raw.get("source_files"), test_file)
    return (test_node, sources) if sources is not None else None


def _valid_attempt_pair(raw: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]] | None:
    fixed = _valid_replay_attempts(raw.get("fixed"))
    restored = _valid_replay_attempts(raw.get("restored"))
    if fixed is None or restored is None or len(fixed) != len(restored):
        return None
    if (len(fixed) == 0) != (raw.get("test_sha256") is None):
        return None
    return fixed, restored


def validate_regression_replay_payload(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict) or set(raw.keys()) != _REPLAY_FIELDS:
        return None
    if not _valid_replay_header(raw) or raw.get("verdict") not in _REPLAY_VERDICTS:
        return None
    targets = _valid_replay_targets(raw)
    attempts = _valid_attempt_pair(raw)
    if targets is None or attempts is None:
        return None
    test_node, sources = targets
    fixed, restored = attempts
    return {
        "schema_version": 1,
        "head_sha": raw["head_sha"],
        "base_sha": raw["base_sha"],
        "merge_base_sha": raw["merge_base_sha"],
        "pr_number": raw["pr_number"],
        "run_id": raw["run_id"],
        "run_attempt": raw["run_attempt"],
        "skylos_version": raw["skylos_version"],
        "plan_sha256": raw["plan_sha256"],
        "test": test_node,
        "test_sha256": raw["test_sha256"],
        "source_files": sources,
        "expected_assertion": raw["expected_assertion"],
        "verdict": raw["verdict"],
        "fixed": fixed,
        "restored": restored,
    }


def regression_replay_upload_receipt(result_json: Any) -> dict[str, Any] | None:
    """Validate and project a regression_replay receipt per upload_contract/v1.json."""
    if not isinstance(result_json, dict):
        return None
    return validate_regression_replay_payload(result_json.get("regression_replay"))


def load_regression_replay_for_upload(
    receipt_path: str | Path,
) -> tuple[dict[str, Any] | None, str | None]:
    """Safely read and validate a regression replay JSON file for --upload."""
    target = Path(os.path.abspath(str(receipt_path)))
    if not os.path.lexists(target) or target.is_symlink() or not target.is_file():
        return None, f"--regression-replay must be an existing regular file: {receipt_path}"
    text = read_text_no_symlink(target, max_bytes=_MAX_REPLAY_BYTES)
    if text is None:
        return None, f"Could not read --regression-replay file: {receipt_path}"
    try:
        parsed = json.loads(text)
    except ValueError:
        return None, f"--regression-replay is not valid JSON: {receipt_path}"
    validated = validate_regression_replay_payload(parsed)
    if validated is None:
        return None, (
            "--regression-replay does not match the Skylos regression replay "
            "upload contract (schema_version=1)"
        )
    return validated, None
