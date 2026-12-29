"""Find the unused code that nothing else in the repository names, and date it."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

from skylos.graveyard.history import (
    PAGE_MARKER,
    GraveyardError,
    Story,
    dates_in_order,
    days_between,
    git,
    has_commits,
    history_is_partial,
    listed_files,
    read_history,
    spoken_age,
    title_without_people,
)
from skylos.graveyard.reach import ReachCheck, definition_size
from skylos.graveyard.source_names import (
    CODE_SUFFIXES,
    SKIPPED_FOLDER,
    NameReader,
    empty_count,
    is_outside_product_code,
    language,
    python_comment_lines,
    without_comment,
)

_SCAN_ENTRY = (
    "import sys; from skylos.cli import main; sys.argv[0] = 'skylos'; sys.exit(main())"
)
_PROGRESS_SECONDS = 20
_LONG_AGO_DAYS = 5 * 365
_LONG_CODE_LINES = 40
_UTF16_MARKS = (b"\xff\xfe", b"\xfe\xff")
OUT_OF_MEMORY_ADVICE = (
    "On a big project it can run out of memory, so try one folder, such as: "
    "skylos graveyard src/"
)


@dataclass(frozen=True)
class Suspect:
    name: str
    path: str
    line: int
    kind: str


@dataclass
class Grave:
    name: str
    path: str
    line: int
    kind: str
    lines: int
    visitors: int
    born: str | None = None
    died: str | None = None
    by: dict[str, str] | None = None
    never: bool = False
    dead_for: str | None = None
    days: int = -1
    epitaph: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass
class Mentions:
    """How the files say each name today."""

    counts: dict[str, dict[str, int]]
    elsewhere: set[str]
    pages: list[str]


def _scan_command(root: Path, folder: str) -> list[str]:
    # Tests, docs, samples and vendored folders stay out of the scan to save
    # time. Whatever they name still counts later, in ``read_mentions``.
    folders = {part for path in listed_files(root) for part in path.split("/")[:-1]}
    skipped = sorted(name for name in folders if SKIPPED_FOLDER.fullmatch(name))
    command = [sys.executable, "-P", "-c", _SCAN_ENTRY, folder]
    command += ["--format", "json", "--no-upload"]
    return command + [arg for name in skipped for arg in ("--exclude", name)]


def _run_scan(root: Path, folder: str, tell: Callable[[str], None]) -> dict:
    environment = {
        **os.environ,
        "SKYLOS_CUSTOM_RULES": "[]",
        "SKYLOS_NO_TELEMETRY": "1",
    }
    with tempfile.TemporaryFile() as answer, tempfile.TemporaryFile() as notes:
        started = time.monotonic()
        said = 0
        with subprocess.Popen(
            _scan_command(root, folder),
            cwd=root,
            env=environment,
            stdout=answer,
            stderr=notes,
        ) as process:
            while process.poll() is None:
                time.sleep(0.2)
                if time.monotonic() - started > said + _PROGRESS_SECONDS:
                    said += _PROGRESS_SECONDS
                    tell(f"  still reading the code, {said} seconds")
        answer.seek(0)
        notes.seek(0)
        text = answer.read().decode("utf-8", "replace")
        try:
            return json.loads(text[text.index("{") :])
        except ValueError as exc:
            detail = notes.read().decode("utf-8", "replace")[-600:]
            raise GraveyardError(
                f"The scan gave no result. {OUT_OF_MEMORY_ADVICE}\n{detail}".rstrip()
            ) from exc


def find_suspects(
    root: Path, folder: str, tell: Callable[[str], None]
) -> list[Suspect]:
    """Functions and classes that the dead code scan calls unused, tests aside."""
    result = _run_scan(root, folder, tell)
    suspects = []
    for kind in ("unused_functions", "unused_classes"):
        for item in result.get(kind) or []:
            file = os.path.realpath(os.path.join(root, item["file"]))
            path = Path(os.path.relpath(file, os.path.realpath(root))).as_posix()
            name = (item.get("simple_name") or item["name"]).split(".")[-1]
            if path.startswith("..") or is_outside_product_code(path):
                continue
            if re.fullmatch(r"\w+", name):
                suspects.append(
                    Suspect(name, path, item["line"], item.get("type", "function"))
                )
    return suspects


def _readable_text(file: Path) -> str | None:
    if file.is_symlink() or not file.is_file():
        return None
    data = file.read_bytes()
    if data[:2] in _UTF16_MARKS:
        return data.decode("utf-16", "replace")
    if b"\0" in data[:8000]:
        return None
    return data.decode("utf-8", "replace")


def _count_code(reader: NameReader, path: str, text: str, found: Mentions) -> None:
    real_comments = (
        python_comment_lines(text) if path.endswith((".py", ".pyi")) else None
    )
    for number, line in enumerate(text.split("\n"), 1):
        for name, role in reader.roles(line, path):
            found.counts[name][role] += 1
        if real_comments is not None and number not in real_comments:
            code = without_comment(line, path)
            found.elsewhere |= reader.mentioned(line) - reader.mentioned(code)


def read_mentions(root: Path, names: set[str]) -> Mentions:
    """Count every name in every tracked file, submodules included.

    A name in docs, C sources, notebooks or a submodule may be public or be
    called from there, so it is kept apart in ``elsewhere``.
    """
    reader = NameReader(names)
    found = Mentions({name: empty_count() for name in names}, set(), [])
    own = set(listed_files(root))
    for path in own | set(listed_files(root, "--recurse-submodules")):
        text = _readable_text(root / path)
        if text is None:
            continue
        if PAGE_MARKER in text[:2000]:
            found.pages.append(path)
            continue
        mentioned = reader.mentioned(text)
        if not mentioned:
            continue
        if path in own and language(path) in CODE_SUFFIXES:
            _count_code(reader, path, text, found)
        else:
            found.elsewhere |= mentioned
    return found


def _is_unmentioned(suspect: Suspect, mentions: Mentions) -> bool:
    count = mentions.counts[suspect.name]
    if suspect.name in mentions.elsewhere or count["defs"] != 1:
        return False
    if count["uses"] or count["vendored"]:
        return False
    # Public and tested code may be there for people outside this repository.
    return not count["tests"] or suspect.name.startswith("_")


def _select(root: Path, suspects: list[Suspect], mentions: Mentions) -> list[Grave]:
    quiet = [s for s in suspects if _is_unmentioned(s, mentions)]
    if not quiet:
        return []
    check = ReachCheck(root)
    graves: dict[str, Grave] = {}
    for s in quiet:
        if s.name in graves or check.may_be_reached(s.name, s.path, s.line, s.kind):
            continue
        graves[s.name] = Grave(
            **asdict(s),
            lines=definition_size(root, s.path, s.line),
            visitors=mentions.counts[s.name]["tests"],
        )
    return list(graves.values())


def _story_is_sure(story: Story, today: str) -> bool:
    if story.born is None or story.vendored:
        return False
    days = [story.born.day]
    if story.last_use_removed:
        days.append(story.last_use_removed.day)
    return dates_in_order(*days, today)


def _add_dates(grave: Grave, story: Story, today: str) -> None:
    grave.born = story.born.day
    grave.never = not story.ever_used
    end = story.last_use_removed
    if end:
        grave.died = end.day
        grave.by = {"commit": end.sha, "title": title_without_people(end.title)}
    since = grave.died or (grave.born if grave.never else None)
    if since:
        grave.dead_for = spoken_age(since, today)
        grave.days = days_between(since, today)


def epitaph(grave: Grave) -> str:
    if grave.visitors:
        return "Only its own tests still visit."
    if grave.never:
        return _epitaph_of_the_never_used(grave)
    if not grave.died:
        return "Date of death unknown."
    name = re.escape(grave.name)
    if re.search(rf"\b(remove|drop|delete)\w*\b.*\b{name}\b", grave.by["title"], re.I):
        return "Survived its own removal."
    if grave.born == grave.died:
        return "Died the day it was born."
    if grave.days > _LONG_AGO_DAYS:
        return f"Stayed {grave.days // 365.25:.0f} years too long."
    return "Outlived the last code that used it."


def _epitaph_of_the_never_used(grave: Grave) -> str:
    if grave.days > _LONG_AGO_DAYS:
        return f"Waited {grave.days // 365.25:.0f} years to be used."
    if grave.lines >= _LONG_CODE_LINES:
        return f"{grave.lines} lines. Never used."
    return "Written. Never used."


def date_graves(
    root: Path, graves: list[Grave], mentions: Mentions, today: str
) -> None:
    if graves and has_commits(root) and not history_is_partial(root):
        names = {grave.name for grave in graves}
        stories, counts = read_history(root, names, mentions.pages)
        for grave in graves:
            story = stories[grave.name]
            same_as_today = counts[grave.name] == mentions.counts[grave.name]
            if same_as_today and _story_is_sure(story, today):
                _add_dates(grave, story, today)
    for grave in graves:
        grave.epitaph = epitaph(grave)
    graves.sort(key=lambda grave: (-grave.days, -grave.lines, grave.name))


def dig(
    root: Path, folder: str, today: str, tell: Callable[[str], None]
) -> tuple[list[Grave], int]:
    """The graves, oldest first, and how many suspects got none."""
    suspects = find_suspects(root, folder, tell)
    if not suspects:
        return [], 0
    mentions = read_mentions(root, {suspect.name for suspect in suspects})
    graves = _select(root, suspects, mentions)
    date_graves(root, graves, mentions, today)
    return graves, len(suspects) - len(graves)


def check_files_are_here(root: Path) -> list[str]:
    """Refuse a sparse checkout, and list the submodules that are not here."""
    marks = git(root, "ls-files", "-v", "-z").split("\0")
    hidden = sum(entry[:1] in ("S", "s") for entry in marks)
    if hidden:
        raise GraveyardError(
            f"{hidden:,} files of this repository are not checked out, and they may "
            "use the code. Run `git sparse-checkout disable` first."
        )
    entries = git(root, "ls-files", "-s", "-z").split("\0")
    inner = [e.split("\t", 1)[1] for e in entries if e.startswith("160000 ")]
    return [path for path in inner if not (root / path / ".git").exists()]
