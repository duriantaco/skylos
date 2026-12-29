"""Read from Git when a name was introduced and when its last use went away."""

from __future__ import annotations

import datetime as dt
import re
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from skylos.core.git_safety import read_only_git_command, read_only_git_environment
from skylos.graveyard.source_names import CODE_SUFFIXES, NameReader, empty_count

PAGE_MARKER = '<meta name="generator" content="Skylos graveyard">'
_GIT_SETTINGS = (
    "diff.noprefix=false",
    "diff.mnemonicPrefix=false",
    "diff.interHunkContext=0",
    "core.quotePath=false",
)
_LOG_OPTIONS = (
    "--src-prefix=a/",
    "--dst-prefix=b/",
    "--first-parent",
    "-m",
    "-p",
    "-U0",
    "--no-renames",
    "--no-color",
    "--no-ext-diff",
    "--no-textconv",
    "--reverse",
    "--format=%x01%h|%cs|%s",
)


class GraveyardError(Exception):
    """A reason, in plain words, why no graveyard can be made."""


@dataclass(frozen=True)
class Commit:
    sha: str
    day: str
    title: str


@dataclass
class Story:
    born: Commit | None = None
    last_use_removed: Commit | None = None
    ever_used: bool = False
    vendored: bool = False


def _git_command(root: Path | str, *args: str) -> list[str]:
    return read_only_git_command(
        ["-C", str(root), *args], config_overrides=_GIT_SETTINGS
    )


def git(root: Path | str, *args: str) -> str:
    try:
        done = subprocess.run(
            _git_command(root, *args),
            env=read_only_git_environment(),
            capture_output=True,
        )
    except OSError as exc:
        raise GraveyardError("This needs Git.") from exc
    if done.returncode not in (0, 1):
        reason = done.stderr.decode("utf-8", "replace").strip()
        raise GraveyardError(f"git: {reason[:300]}")
    return done.stdout.decode("utf-8", "replace")


def listed_files(root: Path | str, *args: str) -> list[str]:
    return [path for path in git(root, "ls-files", "-z", *args).split("\0") if path]


def history_is_partial(root: Path | str) -> bool:
    """True for a shallow clone or one where Git downloads old files on demand."""
    if git(root, "rev-parse", "--is-shallow-repository").strip() == "true":
        return True
    partial = r"^remote\..*\.(promisor|partialclonefilter)$"
    return bool(git(root, "config", "--get-regexp", partial).strip())


def has_commits(root: Path | str) -> bool:
    return bool(git(root, "rev-parse", "--verify", "--quiet", "HEAD").strip())


def _log_command(root: Path | str, pages: Iterable[str]) -> list[str]:
    paths = [f"*.{suffix}" for suffix in CODE_SUFFIXES]
    paths += ["*akefile", ":(exclude,glob)**/graveyard.html"]
    paths += [f":(exclude,literal){page}" for page in pages]
    return _git_command(root, "log", *_LOG_OPTIONS, "--", *paths)


class _HistoryReader:
    """Keep a running count of every name while the log goes by, oldest first."""

    def __init__(self, names: Iterable[str]):
        self.names = NameReader(names)
        self.counts = {name: empty_count() for name in self.names.names}
        self.stories = {name: Story() for name in self.names.names}
        self._commit: Commit | None = None
        self._paths = {"-": "", "+": ""}
        self._before: dict[str, dict[str, int]] = {}
        self._own_pages: set[str] = set()

    def read(self, line: str) -> None:
        if line[:1] == "\x01":
            self.finish_commit()
            self._commit = Commit(*line[1:].split("|", 2))
        elif _is_file_header(line):
            # Git ends a path that has a space in it with a tab.
            self._paths[line[0]] = line[6:].rstrip("\t")
        elif PAGE_MARKER in line:
            self._own_pages.add(self._paths.get(line[:1], ""))
        elif line[:1] in ("+", "-"):
            self._read_change(line[0], line[1:])

    def _read_change(self, sign: str, text: str) -> None:
        path = self._paths[sign]
        if path in self._own_pages:
            return
        for name, role in self.names.roles(text, path):
            self._before.setdefault(name, dict(self.counts[name]))
            self.stories[name].vendored |= role == "vendored"
            self.counts[name][role] += 1 if sign == "+" else -1

    def finish_commit(self) -> None:
        for name, before in self._before.items():
            count, story = self.counts[name], self.stories[name]
            if count["defs"] and not before["defs"]:
                story.born, story.last_use_removed = self._commit, None
            if count["uses"] > 0:
                story.ever_used, story.last_use_removed = True, None
            elif before["uses"] > 0 and story.ever_used:
                story.last_use_removed = self._commit
        self._before.clear()


def _is_file_header(line: str) -> bool:
    if line[:4] not in ("--- ", "+++ "):
        return False
    return line[4:6] in ("a/", "b/") or line[4:] == "/dev/null"


def read_history(
    root: Path | str, names: Iterable[str], pages: Iterable[str] = ()
) -> tuple[dict[str, Story], dict[str, dict[str, int]]]:
    """Walk the history of the current branch once and follow every name."""
    reader = _HistoryReader(names)
    with subprocess.Popen(
        _log_command(root, pages),
        env=read_only_git_environment(),
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as process:
        for raw in process.stdout:
            reader.read(raw.decode("utf-8", "replace").rstrip("\r\n"))
        reader.finish_commit()
    if process.returncode:
        raise GraveyardError("Git could not read the history of this branch.")
    return reader.stories, reader.counts


def title_without_people(title: str) -> str:
    title = re.sub(
        r"^Merge pull request (#\d+) from \S+.*", r"Merge pull request \1", title
    )
    title = re.sub(r"^Merge (remote-tracking )?branch .*", "Merge a branch", title)
    title = re.sub(r"<?[\w.+-]+@[\w-]+\.[\w.-]+>?|(?<=by )@[\w-]+", "(someone)", title)
    return title if len(title) <= 72 else title[:69].rstrip() + "..."


def dates_in_order(*days: str) -> bool:
    """False when a commit carries a date that cannot be right."""
    try:
        parsed = [dt.date.fromisoformat(day) for day in days]
    except ValueError:
        return False
    return parsed == sorted(parsed)


def days_between(start: str, end: str) -> int:
    return (dt.date.fromisoformat(end) - dt.date.fromisoformat(start)).days


def spoken_age(start: str, end: str) -> str:
    days = days_between(start, end)
    if days >= 731:
        return f"{days // 365.25:.0f} years"
    if days >= 60:
        return f"{days // 30.44:.0f} months"
    return f"{days} day" + ("" if days == 1 else "s")
