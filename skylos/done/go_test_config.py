"""SKY-A112 advice when an existing go test command gains a filter."""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import PurePosixPath

from skylos.commands import hook_shell_lex as shell
from skylos.done import ci_checks
from skylos.done.base import Comparison
from skylos.done.test_config import ConfigFinding

_SELECTOR = re.compile(r"--?(?:test\.)?(run|skip|short)(?:=(.*))?", re.DOTALL)
_DESCRIPTION = {
    "run": "select tests by name",
    "skip": "exclude matching tests",
    "short": "enable short mode",
}


def _kind(path: str) -> str | None:
    file = PurePosixPath(path)
    if ci_checks.is_ci_file(path):
        return "workflow"
    if file.name in {"makefile", "Makefile", "GNUmakefile"} or file.suffix == ".mk":
        return "make"
    if file.suffix in {".sh", ".bash", ".zsh", ".ksh"}:
        return "script"
    if not file.suffix:
        return "shebang"
    return None


def _workflow(path: str, text: str):
    data = ci_checks._load(text) or {}
    if ci_checks.is_gitlab_ci(path):
        for job, config in data.items():
            if isinstance(config, dict) and not str(job).startswith("."):
                script = config.get("script")
                for run in script if isinstance(script, list) else [script]:
                    if isinstance(run, str):
                        yield (str(job),), run
        return
    jobs = data.get("jobs")
    for job, config in jobs.items() if isinstance(jobs, dict) else ():
        steps = config.get("steps") if isinstance(config, dict) else None
        for step in steps if isinstance(steps, list) else ():
            if isinstance(step, dict) and isinstance(step.get("run"), str):
                identity = step.get("id") or step.get("name") or ""
                directory = step.get("working-directory", "")
                yield (str(job), str(identity), str(directory)), step["run"]


def _recipes(text: str):
    target = ""
    for line in text.replace("\\\n", " ").replace("$$", "$").splitlines():
        if line.startswith("\t"):
            if target:
                yield (target,), line.lstrip().lstrip("@+-")
        elif line.strip() and not line.lstrip().startswith("#"):
            name, colon, rule = line.partition("#")[0].partition(":")
            target = (
                name.strip()
                if colon and "=" not in name and not rule.startswith("=")
                else ""
            )
            if target and ";" in rule:
                yield (target,), rule.split(";", 1)[1].lstrip().lstrip("@+-")


def _scripts(path: str, text: str):
    kind = _kind(path)
    if kind == "workflow":
        yield from _workflow(path, text)
    elif kind == "make":
        yield from _recipes(text)
    elif kind == "script" or (
        kind == "shebang" and re.match(r"#![^\n]*[/ ](?:ba|z|k|da)?sh\b", text)
    ):
        yield (), text


def _test_index(words: list[str]) -> int | None:
    for i, word in enumerate(words):
        if word in {"env", "time", "command", "exec", "then", "do"} or re.match(
            r"^[A-Za-z_]\w*=", word
        ):
            continue
        if PurePosixPath(word).name not in {"go", "go.exe"}:
            return None
        i += 1
        if i < len(words) and words[i] == "-C":
            i += 2
        elif i < len(words) and words[i].startswith("-C="):
            i += 1
        return i if i < len(words) and words[i] == "test" else None
    return None


def _go_commands(script: str):
    if shell.truncates(script):
        return
    prepared, substitutions = shell.prepare(script)
    directory = ()
    for pipeline in shell.pipelines(shell.tokens(prepared)):
        for command in pipeline:
            words = command.words
            if words[:1] == ["cd"]:
                directory = tuple(words)
                continue
            index = _test_index(words)
            if index is not None:
                # The lexer replaces substitutions by number. Distinct package
                # expressions can otherwise look like the same command.
                identity = tuple(substitutions), directory, tuple(words[: index + 1])
                yield identity, words[index + 1 :]


def _effective(name: str, value: str | None) -> bool | None:
    if name == "short":
        if value in (None, "true", "True", "TRUE", "1", "t", "T"):
            return True
        if value in ("false", "False", "FALSE", "0", "f", "F"):
            return False
        return None
    if (
        value is None
        or shell.SUBSTITUTION_RE.search(value)
        or re.search(r"\$[\w{(]", value)
    ):
        return None
    pattern = value.replace(shell.LITERAL_DOLLAR, "$")
    if name == "skip":
        return pattern not in {"", "^$"}
    return pattern not in {"", ".", ".*", "^.*", "^.*$", ".*$", "^", "$", ".+", "^.+$"}


def _filters(args: list[str]):
    # Go accepts flags on either side of the package list. A repeated flag
    # replaces its previous value. Arguments after -args go to the test binary.
    rest = []
    selected = set()
    tokens = iter(args)
    for token in tokens:
        if token in {"--", "-args", "--args"}:
            rest.extend((token, *tokens))
            break
        if token in {"-c", "--c", "-n", "--n"} or re.fullmatch(
            r"--?(?:test\.)?list(?:=.*)?", token
        ):
            return None
        flag = _SELECTOR.fullmatch(token)
        if not flag:
            rest.append(token)
            continue
        name, value = flag.groups()
        if name != "short" and value is None:
            value = next(tokens, None)
        enabled = _effective(name, value)
        if enabled is None:
            return None
        if enabled:
            selected.add(name)
        else:
            selected.discard(name)
    return tuple(rest), frozenset(selected)


def _runs(path: str, text: str):
    runs = defaultdict(set)
    for scope, script in _scripts(path, text):
        for command, args in _go_commands(script):
            parsed = _filters(args)
            if parsed is not None:
                rest, flags = parsed
                runs[scope, command, rest].add(flags)
    return runs


def _new_filters(before, after):
    # A new focused run alongside an unchanged full run removes no coverage.
    for key in after:
        if key not in before:
            continue
        removed = before[key] - after[key]
        for flags in sorted(after[key] - before[key], key=sorted):
            if any(other < flags for other in after[key]):
                continue
            candidates = [old for old in removed if old < flags]
            if len(candidates) == 1:
                yield key[0], flags - candidates[0]


def _locations(text: str, added: set[int]) -> dict[str, int | None]:
    locations = {}
    for number, line in enumerate(text.splitlines(), 1):
        if number in added:
            for name in re.findall(r"-(?:test\.)?(short|run|skip)\b", line):
                locations[name] = number if name not in locations else None
    return locations


def detect_go_test_filters(comparison: Comparison) -> list[ConfigFinding]:
    findings = []
    for change in comparison.changed:
        if not change.base_path or not change.head_path or not _kind(change.path):
            continue
        head = comparison.head_text(change.path)
        if not head or "go" not in head:
            continue
        before = _runs(change.base_path, comparison.base_text(change.base_path) or "")
        after = _runs(change.path, head)
        changes = list(_new_filters(before, after))
        if not changes:
            continue
        locations = _locations(head, comparison.added_lines(change))
        for scope, flags in changes:
            where = " in " + " / ".join(filter(None, scope)) if scope else ""
            for flag in sorted(flags):
                message = f"go test{where} now uses -{flag} to {_DESCRIPTION[flag]}"
                findings.append(
                    ConfigFinding(change.path, locations.get(flag), message)
                )
    return findings
