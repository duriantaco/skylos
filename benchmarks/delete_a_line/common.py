"""Shared rules: which files are tests, which pull requests are in, how to draw."""

import gzip
import hashlib
import json
import re
from pathlib import PurePosixPath

TOOL_CONFIG = {"pyproject.toml", "setup.cfg", "setup.py", "tox.ini", "pytest.ini", ".pytest.ini", "noxfile.py", ".coveragerc"}

AI_MARKS = re.compile(
    r"generated with \[?claude|co-authored-by:.*\b(claude|copilot|cursor|codex|devin|jules|"
    r"gemini|aider|openhands|amp|windsurf|codeium|chatgpt|gpt-\d|openai|anthropic|roo|cline)\b|"
    r"\b(claude code|copilot|cursor agent|codex|devin|google-labs-jules|chatgpt|openhands|aider)\b|"
    r"\bai[- ](generated|assisted|written)\b|\bllm\b",
    re.I,
)


def load(path):
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rt") as f:
        return [json.loads(line) for line in f]


def is_py_test(path):
    p = PurePosixPath(path)
    return p.suffix == ".py" and (p.name.startswith("test_") or p.stem.endswith("_test"))


def is_tool_config(path):
    """Settings the tests run under. Taking these back would break a run for the wrong reason."""
    name = PurePosixPath(path).name
    return name in TOOL_CONFIG or name.endswith(".lock") or name.startswith("requirements")


def key(pr):
    return f"{pr['baseRepository']['nameWithOwner']}#{pr['number']}"


def rank(seed, pr):
    return hashlib.sha256(f"{seed}|{key(pr)}".encode()).hexdigest()


def draw(prs, seed, n, per_repo=1, taken=None):
    """Walk the pull requests in seeded order, at most `per_repo` from one repository."""
    used = dict(taken or {})
    out = []
    for pr in sorted(prs, key=lambda pr: rank(seed, pr)):
        repo = pr["baseRepository"]["nameWithOwner"]
        if used.get(repo, 0) >= per_repo:
            continue
        used[repo] = used.get(repo, 0) + 1
        out.append(pr)
        if len(out) == n:
            break
    return out
