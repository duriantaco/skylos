import subprocess
from unittest.mock import patch

from skylos.reporting.provenance import (
    FileProvenance,
    ProvenanceReport,
    RiskIntersection,
    _detect_agent_name,
    _merge_ranges,
    _parse_diff_hunks,
    _resolve_base_ref,
    analyze_provenance,
    compute_risk_intersections,
)


def test_detect_agent_name_claude():
    assert _detect_agent_name("Claude <noreply@anthropic.com>") == "claude"


def test_detect_agent_name_copilot():
    assert _detect_agent_name("GitHub Copilot") == "copilot"


def test_detect_agent_name_cursor():
    assert _detect_agent_name("cursor-ai[bot]") == "cursor"


def test_detect_agent_name_devin():
    assert _detect_agent_name("Devin AI <devin@cognition.ai>") == "devin"


def test_detect_agent_name_unknown():
    assert _detect_agent_name("John Doe <john@example.com>") is None


def test_detect_agent_name_anthropic_maps_to_claude():
    assert _detect_agent_name("noreply@anthropic.com") == "claude"


def test_merge_ranges_empty():
    assert _merge_ranges([]) == []


def test_merge_ranges_single():
    assert _merge_ranges([(1, 10)]) == [(1, 10)]


def test_merge_ranges_non_overlapping():
    assert _merge_ranges([(1, 5), (10, 15)]) == [(1, 5), (10, 15)]


def test_merge_ranges_overlapping():
    assert _merge_ranges([(1, 10), (5, 15)]) == [(1, 15)]


def test_merge_ranges_adjacent():
    assert _merge_ranges([(1, 5), (6, 10)]) == [(1, 10)]


def test_merge_ranges_unsorted():
    assert _merge_ranges([(10, 20), (1, 5), (3, 12)]) == [(1, 20)]


def test_merge_ranges_contained():
    assert _merge_ranges([(1, 20), (5, 10)]) == [(1, 20)]


def test_parse_diff_hunks_basic():
    diff = """\
diff --git a/foo.py b/foo.py
--- a/foo.py
+++ b/foo.py
@@ -1,3 +1,5 @@
 line1
+new_line
+another
 line3
"""
    result = _parse_diff_hunks(diff)
    assert "foo.py" in result
    assert result["foo.py"] == [(1, 5)]


def test_parse_diff_hunks_multiple_files():
    diff = """\
diff --git a/a.py b/a.py
--- a/a.py
+++ b/a.py
@@ -10,3 +10,7 @@
 old
+new
diff --git a/b.py b/b.py
--- a/b.py
+++ b/b.py
@@ -1,2 +1,4 @@
 x
+y
"""
    result = _parse_diff_hunks(diff)
    assert "a.py" in result
    assert "b.py" in result
    assert result["a.py"] == [(10, 16)]
    assert result["b.py"] == [(1, 4)]


def test_parse_diff_hunks_multiple_hunks_same_file():
    diff = """\
diff --git a/foo.py b/foo.py
--- a/foo.py
+++ b/foo.py
@@ -1,3 +1,5 @@
 line
+added
@@ -20,3 +22,6 @@
 old
+new
"""
    result = _parse_diff_hunks(diff)
    assert "foo.py" in result
    assert len(result["foo.py"]) == 2
    assert result["foo.py"][0] == (1, 5)
    assert result["foo.py"][1] == (22, 27)


def test_parse_diff_hunks_new_file():
    diff = """\
diff --git a/new.py b/new.py
--- /dev/null
+++ b/new.py
@@ -0,0 +1,10 @@
+line1
+line2
"""
    result = _parse_diff_hunks(diff)
    assert "new.py" in result
    assert result["new.py"] == [(1, 10)]


def test_parse_diff_hunks_deleted_file():
    diff = """\
diff --git a/old.py b/old.py
--- a/old.py
+++ /dev/null
@@ -1,5 +0,0 @@
-line1
-line2
"""
    result = _parse_diff_hunks(diff)
    # A deleted file is touched (lines unknown), so a deletion by an agent
    # still counts as an agent change to that path.
    assert result["old.py"] == []


def test_parse_diff_hunks_rename_binary_and_quoted_paths():
    diff = """\
diff --git a/billing/charge.py b/moved/charge.py
similarity index 100%
rename from billing/charge.py
rename to moved/charge.py
diff --git a/logo.png b/logo.png
index 1..2 100644
Binary files a/logo.png and b/logo.png differ
diff --git "a/sp\\303\\251cial file.py" "b/sp\\303\\251cial file.py"
--- "a/sp\\303\\251cial file.py"
+++ "b/sp\\303\\251cial file.py"
@@ -1,2 +1,3 @@
 a
+b
diff --git a/gone.py b/gone.py
deleted file mode 100644
--- a/gone.py
+++ /dev/null
@@ -1,2 +0,0 @@
-x
-y
"""
    result = _parse_diff_hunks(diff)
    assert result["billing/charge.py"] == []
    assert result["moved/charge.py"] == []
    assert result["logo.png"] == []
    assert result["sp\u00e9cial file.py"] == [(1, 3)]
    assert result["gone.py"] == []


def test_analyze_provenance_reports_status(monkeypatch):
    monkeypatch.delenv("GITHUB_BASE_REF", raising=False)
    with patch("subprocess.check_output", side_effect=_mock_check_output):
        report = analyze_provenance("/fake/repo", base_ref="origin/main")
    expected = {
        "ran": True,
        "reason": None,
        "base_ref": "origin/main",
        "base_sha": "merge_base_sha",
        "fallback_range": False,
        "shallow": False,
        "commits_analyzed": 2,
    }
    assert {key: report.status[key] for key in expected} == expected
    assert report.status["line_records_summary"]["coverage"] == "partial"
    assert report.status["attribution_complete"] is False
    assert report.to_dict()["status"]["ran"] is True


def test_analyze_provenance_status_marks_shallow_and_fallback():
    def mock_output(cmd, **kwargs):
        cmd_str = " ".join(cmd)
        if "is-shallow-repository" in cmd_str:
            return b"true\n"
        if "merge-base" in cmd_str:
            raise subprocess.CalledProcessError(1, cmd)
        if " log " in cmd_str:
            raise subprocess.CalledProcessError(128, cmd)
        return b""

    with patch("subprocess.check_output", side_effect=mock_output):
        report = analyze_provenance("/fake/repo", base_ref="origin/main")
    assert report.status["ran"] is False
    assert report.status["shallow"] is True
    assert report.status["fallback_range"] is True
    assert "shallow clone" in report.status["reason"]
    assert analyze_provenance(None).status == {
        "ran": False,
        "reason": "not a git repository",
    }


def test_parse_diff_hunks_single_line_hunk():
    diff = """\
diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -5,1 +5 @@
 unchanged
"""
    result = _parse_diff_hunks(diff)
    assert result["x.py"] == [(5, 5)]


def test_resolve_base_ref_explicit():
    assert _resolve_base_ref("origin/develop") == "origin/develop"


def test_resolve_base_ref_github_env(monkeypatch):
    monkeypatch.setenv("GITHUB_BASE_REF", "develop")
    assert _resolve_base_ref() == "origin/develop"


def test_resolve_base_ref_default(monkeypatch):
    monkeypatch.delenv("GITHUB_BASE_REF", raising=False)
    assert _resolve_base_ref() == "origin/main"


def test_file_provenance_defaults():
    fp = FileProvenance(file_path="foo.py")
    assert fp.agent_authored is False
    assert fp.agent_lines == []
    assert fp.indicators == []
    assert fp.agent_name is None


def test_provenance_report_to_dict():
    fp = FileProvenance(
        file_path="foo.py",
        agent_authored=True,
        agent_lines=[(1, 10)],
        indicators=[
            {
                "type": "co-author",
                "commit": "abc1234",
                "detail": "Claude",
                "agent_name": "claude",
            }
        ],
        agent_name="claude",
    )
    report = ProvenanceReport(
        files={"foo.py": fp},
        agent_files=["foo.py"],
        human_files=["bar.py"],
        summary={
            "total_files": 2,
            "agent_count": 1,
            "human_count": 1,
            "agents_seen": ["claude"],
        },
        confidence="medium",
    )
    d = report.to_dict()
    assert d["agent_files"] == ["foo.py"]
    assert d["human_files"] == ["bar.py"]
    assert d["confidence"] == "medium"
    assert d["files"]["foo.py"]["agent_authored"] is True
    assert d["files"]["foo.py"]["agent_lines"] == []
    assert d["files"]["foo.py"]["attribution_level"] == "declared"
    assert d["files"]["foo.py"]["agent_name"] == "claude"
    assert d["summary"]["agents_seen"] == ["claude"]


def test_provenance_report_empty_to_dict():
    report = ProvenanceReport()
    d = report.to_dict()
    assert d["files"] == {}
    assert d["agent_files"] == []
    assert d["human_files"] == []
    assert d["confidence"] == "low"


def test_analyze_provenance_no_git_root():
    report = analyze_provenance(None)
    assert report.agent_files == []
    assert report.confidence == "low"


GIT_LOG_OUTPUT = (
    "abc1234full|Alice|alice@example.com|Add feature|"
    "Claude <noreply@anthropic.com>\n"
    "def5678full|Bob|bob@example.com|Fix bug|\n"
)

DIFF_TREE_OUTPUT = """\
diff --git a/src/main.py b/src/main.py
--- a/src/main.py
+++ b/src/main.py
@@ -10,3 +10,8 @@
 old_line
+new_ai_line
"""

DIFF_NAME_ONLY = "src/main.py\nREADME.md\n"

MERGE_BASE = "merge_base_sha\n"


def _mock_check_output(cmd, **kwargs):
    cmd_str = " ".join(cmd)
    if "merge-base" in cmd_str:
        return MERGE_BASE.encode()
    if " log " in cmd_str:
        return GIT_LOG_OUTPUT.encode()
    if "diff-tree" in cmd_str:
        return DIFF_TREE_OUTPUT.encode()
    if "diff" in cmd_str and "--name-only" in cmd_str:
        return DIFF_NAME_ONLY.encode()
    return b""


def test_analyze_provenance_detects_ai_commit():
    with patch("subprocess.check_output", side_effect=_mock_check_output):
        report = analyze_provenance("/fake/repo", base_ref="origin/main")

    assert "src/main.py" in report.agent_files
    assert "README.md" in report.unknown_files
    assert report.human_files == []
    assert report.confidence == "low"
    assert "claude" in report.summary["agents_seen"]
    assert report.files["src/main.py"].agent_authored is True
    assert report.files["src/main.py"].agent_name == "claude"
    assert report.files["src/main.py"].agent_lines == []


def test_analyze_provenance_no_ai_commits():
    log_no_ai = "abc1234full|Alice|alice@example.com|Normal commit|\n"
    diff_names = "foo.py\n"

    def mock_output(cmd, **kwargs):
        cmd_str = " ".join(cmd)
        if "merge-base" in cmd_str:
            return MERGE_BASE.encode()
        if " log " in cmd_str:
            return log_no_ai.encode()
        if "diff" in cmd_str and "--name-only" in cmd_str:
            return diff_names.encode()
        return b""

    with patch("subprocess.check_output", side_effect=mock_output):
        report = analyze_provenance("/fake/repo")

    assert report.agent_files == []
    assert "foo.py" in report.unknown_files
    assert report.confidence == "low"


def test_analyze_provenance_email_detection():
    log = "abc1234full|copilot[bot]|copilot[bot]@users.noreply.github.com|Auto-fix|\n"
    diff_tree = """\
diff --git a/fix.py b/fix.py
--- a/fix.py
+++ b/fix.py
@@ -1,1 +1,3 @@
+autofix
"""
    diff_names = "fix.py\n"

    def mock_output(cmd, **kwargs):
        cmd_str = " ".join(cmd)
        if "merge-base" in cmd_str:
            return MERGE_BASE.encode()
        if " log " in cmd_str:
            return log.encode()
        if "diff-tree" in cmd_str:
            return diff_tree.encode()
        if "diff" in cmd_str and "--name-only" in cmd_str:
            return diff_names.encode()
        return b""

    with patch("subprocess.check_output", side_effect=mock_output):
        report = analyze_provenance("/fake/repo")

    assert "fix.py" in report.agent_files
    assert report.files["fix.py"].agent_name == "copilot"


def test_analyze_provenance_message_detection():
    log = "abc1234full|Dev|dev@co.com|Generated with Claude Code: module|\n"
    diff_tree = """\
diff --git a/gen.py b/gen.py
--- a/gen.py
+++ b/gen.py
@@ -1,1 +1,5 @@
+generated
"""
    diff_names = "gen.py\n"

    def mock_output(cmd, **kwargs):
        cmd_str = " ".join(cmd)
        if "merge-base" in cmd_str:
            return MERGE_BASE.encode()
        if " log " in cmd_str:
            return log.encode()
        if "diff-tree" in cmd_str:
            return diff_tree.encode()
        if "diff" in cmd_str and "--name-only" in cmd_str:
            return diff_names.encode()
        return b""

    with patch("subprocess.check_output", side_effect=mock_output):
        report = analyze_provenance("/fake/repo")

    assert "gen.py" in report.agent_files


def test_analyze_provenance_merge_base_fallback():
    """When merge-base fails, falls back to HEAD~10."""

    call_log = []

    def mock_output(cmd, **kwargs):
        cmd_str = " ".join(cmd)
        call_log.append(cmd_str)
        if "merge-base" in cmd_str:
            raise subprocess.CalledProcessError(1, cmd)
        if " log " in cmd_str:
            assert "HEAD~10..HEAD" in cmd_str
            return b""
        if "diff" in cmd_str and "--name-only" in cmd_str:
            return b""
        return b""

    with patch("subprocess.check_output", side_effect=mock_output):
        report = analyze_provenance("/fake/repo")

    assert report.agent_files == []


def test_analyze_provenance_git_log_failure():
    def mock_output(cmd, **kwargs):
        cmd_str = " ".join(cmd)
        if "merge-base" in cmd_str:
            return MERGE_BASE.encode()
        if " log " in cmd_str:
            raise subprocess.CalledProcessError(1, cmd)
        return b""

    with patch("subprocess.check_output", side_effect=mock_output):
        report = analyze_provenance("/fake/repo")

    assert report.agent_files == []
    assert report.confidence == "low"


def test_analyze_provenance_multiple_agents():
    log = (
        "abc1234full|Dev|dev@co.com|Add feature|Claude <noreply@anthropic.com>\n"
        "def5678full|copilot[bot]|copilot[bot]@noreply.github.com|Auto fix|\n"
    )
    diff_tree_abc = """\
diff --git a/a.py b/a.py
--- a/a.py
+++ b/a.py
@@ -1,1 +1,3 @@
+code
"""
    diff_tree_def = """\
diff --git a/b.py b/b.py
--- a/b.py
+++ b/b.py
@@ -5,1 +5,4 @@
+fix
"""
    diff_names = "a.py\nb.py\n"

    def mock_output(cmd, **kwargs):
        cmd_str = " ".join(cmd)
        if "merge-base" in cmd_str:
            return MERGE_BASE.encode()
        if " log " in cmd_str:
            return log.encode()
        if "diff-tree" in cmd_str:
            if "abc1234full" in cmd_str:
                return diff_tree_abc.encode()
            if "def5678full" in cmd_str:
                return diff_tree_def.encode()
            return b""
        if "diff" in cmd_str and "--name-only" in cmd_str:
            return diff_names.encode()
        return b""

    with patch("subprocess.check_output", side_effect=mock_output):
        report = analyze_provenance("/fake/repo")

    assert sorted(report.agent_files) == ["a.py", "b.py"]
    assert "claude" in report.summary["agents_seen"]
    assert "copilot" in report.summary["agents_seen"]
    assert report.files["a.py"].agent_name == "claude"
    assert report.files["b.py"].agent_name == "copilot"


def test_repeated_declarations_do_not_strengthen_authorship_confidence():
    """Many declarations still do not establish recorded line authorship."""
    lines = []
    for i in range(10):
        sha = f"sha{i:04d}full"
        lines.append(f"{sha}|Dev|dev@co.com|Change {i}|Claude <noreply@anthropic.com>")
    log = "\n".join(lines) + "\n"

    diff_template = """\
diff --git a/f{i}.py b/f{i}.py
--- a/f{i}.py
+++ b/f{i}.py
@@ -1,1 +1,2 @@
+code
"""
    diff_names = "\n".join(f"f{i}.py" for i in range(10)) + "\n"

    def mock_output(cmd, **kwargs):
        cmd_str = " ".join(cmd)
        if "merge-base" in cmd_str:
            return MERGE_BASE.encode()
        if " log " in cmd_str:
            return log.encode()
        if "diff-tree" in cmd_str:
            for i in range(10):
                sha = f"sha{i:04d}full"
                if sha in cmd_str:
                    return diff_template.format(i=i).encode()
            return b""
        if "diff" in cmd_str and "--name-only" in cmd_str:
            return diff_names.encode()
        return b""

    with patch("subprocess.check_output", side_effect=mock_output):
        report = analyze_provenance("/fake/repo")

    assert report.confidence == "low"
    assert report.summary["declared_count"] == 10


def test_risk_intersection_to_dict():
    ri = RiskIntersection(
        high_risk=[
            {
                "file_path": "a.py",
                "agent_name": "claude",
                "reasons": [
                    "ai_authored",
                    "has_llm_integration",
                    "failed_defense_check",
                ],
            }
        ],
        medium_risk=[
            {
                "file_path": "b.py",
                "agent_name": "copilot",
                "reasons": ["ai_authored", "has_llm_integration"],
            }
        ],
        summary={"high": 1, "medium": 1, "total_ai_files": 3},
    )
    d = ri.to_dict()
    assert len(d["high_risk"]) == 1
    assert len(d["medium_risk"]) == 1
    assert d["summary"]["high"] == 1


def test_risk_intersection_empty():
    ri = RiskIntersection(summary={"high": 0, "medium": 0, "total_ai_files": 0})
    d = ri.to_dict()
    assert d["high_risk"] == []
    assert d["medium_risk"] == []


def _make_provenance_report(agent_files_dict):
    files = {}
    agent_files = []
    for fpath, agent_name in agent_files_dict.items():
        files[fpath] = FileProvenance(
            file_path=fpath,
            agent_authored=True,
            agent_lines=[(1, 10)],
            indicators=[],
            agent_name=agent_name,
        )
        agent_files.append(fpath)
    return ProvenanceReport(
        files=files,
        agent_files=sorted(agent_files),
        human_files=[],
        summary={
            "total_files": len(agent_files),
            "agent_count": len(agent_files),
            "human_count": 0,
            "agents_seen": [],
        },
        confidence="medium",
    )


def test_compute_risk_no_ai_files():
    report = ProvenanceReport()
    result = compute_risk_intersections("/fake", report)
    assert result.high_risk == []
    assert result.medium_risk == []
    assert result.summary["total_ai_files"] == 0


@patch("skylos.defend.engine.run_defense_checks")
@patch("skylos.discover.detector.detect_integrations")
def test_compute_risk_no_overlap(mock_detect, mock_defense):
    """AI files exist but no LLM integrations or defense failures → no risk."""
    from skylos.defend.result import DefenseScore, OpsScore

    mock_detect.return_value = ([], None)
    mock_defense.return_value = (
        [],
        DefenseScore(
            weighted_score=0,
            weighted_max=0,
            passed=0,
            total=0,
            score_pct=100,
            risk_rating="minimal",
        ),
        OpsScore(passed=0, total=0, score_pct=100, rating="good"),
    )

    report = _make_provenance_report({"src/clean.py": "claude"})
    result = compute_risk_intersections("/fake", report)

    assert result.high_risk == []
    assert result.medium_risk == []
    assert result.summary["total_ai_files"] == 1


@patch("skylos.defend.engine.run_defense_checks")
@patch("skylos.discover.detector.detect_integrations")
def test_compute_risk_medium_integration_only(mock_detect, mock_defense):
    """AI file has LLM integration but defense passes → medium risk."""
    from skylos.discover.integration import LLMIntegration
    from skylos.defend.result import DefenseScore, OpsScore

    integration = LLMIntegration(
        provider="openai", location="/fake/src/api.py:10", integration_type="chat"
    )
    mock_detect.return_value = ([integration], None)
    mock_defense.return_value = (
        [],
        DefenseScore(
            weighted_score=10,
            weighted_max=10,
            passed=5,
            total=5,
            score_pct=100,
            risk_rating="minimal",
        ),
        OpsScore(passed=0, total=0, score_pct=100, rating="good"),
    )

    report = _make_provenance_report({"src/api.py": "claude"})
    result = compute_risk_intersections("/fake", report)

    assert result.high_risk == []
    assert len(result.medium_risk) == 1
    assert result.medium_risk[0]["file_path"] == "src/api.py"
    assert "has_llm_integration" in result.medium_risk[0]["reasons"]


@patch("skylos.defend.engine.run_defense_checks")
@patch("skylos.discover.detector.detect_integrations")
def test_compute_risk_medium_defense_only(mock_detect, mock_defense):
    """AI file has failed defense but no integration → medium risk."""
    from skylos.defend.result import DefenseResult, DefenseScore, OpsScore

    mock_detect.return_value = ([], None)
    failed = DefenseResult(
        plugin_id="input-validation",
        passed=False,
        integration_location="/fake/src/handler.py:5",
        location="/fake/src/handler.py:5",
        message="No input validation",
        severity="high",
        weight=3,
        category="defense",
    )
    mock_defense.return_value = (
        [failed],
        DefenseScore(
            weighted_score=0,
            weighted_max=3,
            passed=0,
            total=1,
            score_pct=0,
            risk_rating="critical",
        ),
        OpsScore(passed=0, total=0, score_pct=100, rating="good"),
    )

    report = _make_provenance_report({"src/handler.py": "copilot"})
    result = compute_risk_intersections("/fake", report)

    assert result.high_risk == []
    assert len(result.medium_risk) == 1
    assert "failed_defense_check" in result.medium_risk[0]["reasons"]


@patch("skylos.defend.engine.run_defense_checks")
@patch("skylos.discover.detector.detect_integrations")
def test_compute_risk_high(mock_detect, mock_defense):
    """AI file has both integration AND failed defense → high risk."""
    from skylos.discover.integration import LLMIntegration
    from skylos.defend.result import DefenseResult, DefenseScore, OpsScore

    integration = LLMIntegration(
        provider="openai", location="/fake/src/agent.py:20", integration_type="chat"
    )
    failed = DefenseResult(
        plugin_id="input-validation",
        passed=False,
        integration_location="/fake/src/agent.py:20",
        location="/fake/src/agent.py:20",
        message="No input validation",
        severity="high",
        weight=3,
        category="defense",
    )
    mock_detect.return_value = ([integration], None)
    mock_defense.return_value = (
        [failed],
        DefenseScore(
            weighted_score=0,
            weighted_max=3,
            passed=0,
            total=1,
            score_pct=0,
            risk_rating="critical",
        ),
        OpsScore(passed=0, total=0, score_pct=100, rating="good"),
    )

    report = _make_provenance_report({"src/agent.py": "claude"})
    result = compute_risk_intersections("/fake", report)

    assert len(result.high_risk) == 1
    assert result.high_risk[0]["file_path"] == "src/agent.py"
    assert result.high_risk[0]["agent_name"] == "claude"
    assert "has_llm_integration" in result.high_risk[0]["reasons"]
    assert "failed_defense_check" in result.high_risk[0]["reasons"]
    assert result.medium_risk == []
    assert result.summary["high"] == 1


@patch("skylos.defend.engine.run_defense_checks")
@patch("skylos.discover.detector.detect_integrations")
def test_compute_risk_mixed(mock_detect, mock_defense):
    """Multiple AI files: one high, one medium, one clean."""
    from skylos.discover.integration import LLMIntegration
    from skylos.defend.result import DefenseResult, DefenseScore, OpsScore

    integrations = [
        LLMIntegration(
            provider="openai", location="/fake/src/a.py:10", integration_type="chat"
        ),
        LLMIntegration(
            provider="anthropic",
            location="/fake/src/b.py:5",
            integration_type="completion",
        ),
    ]
    failed = DefenseResult(
        plugin_id="input-validation",
        passed=False,
        integration_location="/fake/src/a.py:10",
        location="/fake/src/a.py:10",
        message="Missing validation",
        severity="high",
        weight=3,
        category="defense",
    )
    mock_detect.return_value = (integrations, None)
    mock_defense.return_value = (
        [failed],
        DefenseScore(
            weighted_score=0,
            weighted_max=3,
            passed=0,
            total=1,
            score_pct=0,
            risk_rating="critical",
        ),
        OpsScore(passed=0, total=0, score_pct=100, rating="good"),
    )

    report = _make_provenance_report(
        {
            "src/a.py": "claude",
            "src/b.py": "copilot",
            "src/c.py": "cursor",
        }
    )
    result = compute_risk_intersections("/fake", report)

    assert len(result.high_risk) == 1
    assert result.high_risk[0]["file_path"] == "src/a.py"
    assert len(result.medium_risk) == 1
    assert result.medium_risk[0]["file_path"] == "src/b.py"
    assert result.summary["high"] == 1
    assert result.summary["medium"] == 1
    assert result.summary["total_ai_files"] == 3


# --- base pick and terminal output when the default base is missing ---------


def _git(root, *args):
    return subprocess.check_output(
        ["git", "-c", "core.hooksPath=/dev/null", *args],
        cwd=root,
        stderr=subprocess.DEVNULL,
    ).decode().strip()


def _repo_without_remote(root, *, feature_commits=1, main_commits=1):
    """main plus a feature branch whose commits credit an agent; no origin."""
    _git(root, "init", "-b", "main")
    _git(root, "config", "user.name", "Dev")
    _git(root, "config", "user.email", "dev@example.com")
    for index in range(main_commits):
        (root / "base.py").write_text(f"x = {index}\n")
        _git(root, "add", "base.py")
        _git(root, "commit", "-m", f"base {index}")
    _git(root, "checkout", "-b", "feature")
    for index in range(feature_commits):
        (root / f"calc{index}.py").write_text("def add(a, b):\n    return a + b\n")
        _git(root, "add", f"calc{index}.py")
        _git(
            root,
            "commit",
            "-m",
            f"feat {index}\n\nCo-Authored-By: Claude <noreply@anthropic.com>",
        )
    return root


def _no_ci_base(monkeypatch):
    monkeypatch.setattr(
        "skylos.reporting.provenance.github_or_ci_base_ref", lambda: None
    )


def test_missing_origin_main_falls_back_to_the_base_done_picks(tmp_path, monkeypatch):
    _no_ci_base(monkeypatch)
    repo = _repo_without_remote(tmp_path)

    report = analyze_provenance(str(repo))

    assert report.status["ran"] is True
    assert report.status["base_ref"] == "main"
    assert report.status["base_sha"] == _git(repo, "rev-parse", "main")
    assert report.status["fallback_range"] is False
    assert report.status["reason"] is None
    assert report.status["commits_analyzed"] == 1
    assert report.agent_files == ["calc0.py"]


def test_explicit_or_ci_base_is_never_replaced(tmp_path, monkeypatch):
    repo = _repo_without_remote(tmp_path)

    _no_ci_base(monkeypatch)
    explicit = analyze_provenance(str(repo), base_ref="origin/develop")
    assert explicit.status["base_ref"] == "origin/develop"
    assert explicit.status["fallback_range"] is True

    monkeypatch.setattr(
        "skylos.reporting.provenance.github_or_ci_base_ref", lambda: "develop"
    )
    ci = analyze_provenance(str(repo))
    assert ci.status["base_ref"] == "origin/develop"
    assert ci.status["fallback_range"] is True


def test_on_the_target_branch_itself_nothing_changes(tmp_path, monkeypatch):
    _no_ci_base(monkeypatch)
    repo = _repo_without_remote(tmp_path)
    _git(repo, "checkout", "main")

    report = analyze_provenance(str(repo))

    assert report.status["ran"] is False
    assert report.status["base_ref"] == "origin/main"
    assert report.status["reason"] == "git log HEAD~10..HEAD failed"


def _run_cli(repo, *args, in_repo=True):
    from contextlib import nullcontext

    from rich.console import Console

    from skylos.commands.provenance_cmd import run_provenance_command

    console = Console(record=True, width=160, color_system=None)
    code = run_provenance_command(
        [str(repo), *args],
        console_factory=lambda: console,
        progress_factory=lambda *a, **k: nullcontext(
            type("P", (), {"add_task": lambda *a, **k: None})()
        ),
        get_git_root_func=lambda: str(repo) if in_repo else None,
    )
    return code, console.export_text()


def test_terminal_says_didnt_run_instead_of_zeros(tmp_path, monkeypatch):
    _no_ci_base(monkeypatch)
    repo = _repo_without_remote(tmp_path)
    _git(repo, "checkout", "main")

    code, output = _run_cli(repo)

    assert code == 0
    assert (
        "Didn't run: git log HEAD~10..HEAD failed (no merge base with origin/main)"
        in output
    )
    assert "Try: skylos provenance --diff-base <branch or commit>" in output
    assert "Total files changed" not in output
    assert " 0 " not in output


def test_terminal_outside_a_repository_says_where_to_run(tmp_path, monkeypatch):
    _no_ci_base(monkeypatch)

    code, output = _run_cli(tmp_path, in_repo=False)

    assert code == 0
    assert "Didn't run:" in output
    assert "Run it inside a Git repository." in output
    assert "Total files changed" not in output


def test_terminal_flags_a_partial_read_and_still_shows_the_table(tmp_path, monkeypatch):
    _no_ci_base(monkeypatch)
    repo = _repo_without_remote(tmp_path, feature_commits=11)
    _git(repo, "checkout", "-q", "--orphan", "lonely")
    _git(repo, "commit", "-q", "-m", "unrelated")
    _git(repo, "checkout", "-q", "feature")
    _git(repo, "branch", "-D", "main")
    _git(repo, "branch", "-m", "lonely", "main")

    code, output = _run_cli(repo)

    assert code == 0
    assert "Total files changed" in output
    assert (
        "Partial: no merge base with origin/main; only the last 10 commits were read"
        in output
    )
    assert "Try: skylos provenance --diff-base <branch or commit>" in output


def test_terminal_json_flag_is_unchanged_when_it_did_not_run(tmp_path, monkeypatch, capsys):
    import json

    _no_ci_base(monkeypatch)
    repo = _repo_without_remote(tmp_path)
    _git(repo, "checkout", "main")

    code, _ = _run_cli(repo, "--json")
    data = json.loads(capsys.readouterr().out)

    assert code == 0
    assert data["status"]["ran"] is False
    assert data["status"]["reason"] == "git log HEAD~10..HEAD failed"
    assert data["summary"]["total_files"] == 0
