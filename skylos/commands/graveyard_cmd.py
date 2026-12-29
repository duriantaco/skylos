"""``skylos graveyard``: tombstones for unused code, with dates from Git."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import shutil
import sys
from pathlib import Path

from skylos.graveyard.dig import check_files_are_here, dig
from skylos.graveyard.history import GraveyardError, git, history_is_partial
from skylos.graveyard.render import is_our_page, page_html, printable, terminal_text

EXIT_OK = 0
EXIT_ERROR = 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skylos graveyard",
        description=(
            "Draw a tombstone for each function and class that nothing uses, with the "
            "day it was introduced and the day it was last used. The dates come from "
            "your Git history. It writes one page, graveyard.html, and changes no code. "
            "Nothing is uploaded."
        ),
        allow_abbrev=False,
    )
    parser.add_argument(
        "path", nargs="?", default=".", help="the repository, or one folder in it"
    )
    parser.add_argument(
        "--out", default="graveyard.html", help="where to write the page"
    )
    parser.add_argument(
        "--json", action="store_true", help="print the graves as JSON and write no page"
    )
    return parser


def _tell(message: str) -> None:
    print(message, file=sys.stderr)


def _repository(path: str) -> Path:
    if not Path(path).exists():
        raise GraveyardError(f"{printable(path)} does not exist.")
    folder = Path(path) if Path(path).is_dir() else Path(path).parent
    top = git(folder, "rev-parse", "--show-toplevel").strip()
    if not top:
        raise GraveyardError(f"{printable(path)} is not in a Git repository.")
    return Path(top)


def _check_page_can_be_written(out: Path) -> None:
    if out.is_symlink() or (out.exists() and not is_our_page(out)):
        raise GraveyardError(
            f"{printable(str(out))} is already there and is not a page this made. "
            "Pick another name with --out."
        )
    if not os.access(out.parent, os.W_OK):
        raise GraveyardError(f"Cannot write to {printable(str(out.parent))}.")


def _warn_about_missing_parts(root: Path) -> None:
    empty = check_files_are_here(root)
    if empty:
        names = printable(", ".join(empty)[:300])
        _tell(f"Not checked out, so what they use is not counted: {names}")
    if history_is_partial(root):
        _tell(
            "Only part of the history is here, so there will be no dates. "
            "They need a full clone."
        )


def _run(options: argparse.Namespace) -> None:
    root = _repository(options.path)
    out = Path(options.out)
    if not options.json:
        _check_page_can_be_written(out)
    _warn_about_missing_parts(root)
    _tell(
        "Digging. This reads the code and the whole Git history. "
        "Big projects take several minutes."
    )
    folder = "."
    if options.path != ".":
        folder = os.path.relpath(os.path.realpath(options.path), os.path.realpath(root))
    today = dt.date.today().isoformat()
    graves, without_stone = dig(root, folder, today, _tell)
    if options.json:
        print(json.dumps([grave.as_dict() for grave in graves], indent=1))
        return
    if not graves:
        print(
            "\n  No graves here. Skylos found nothing that is surely unused. "
            "It works best on Python.\n"
        )
        return
    out.write_text(page_html(root.name, graves, today), "utf-8")
    columns = shutil.get_terminal_size((100, 24)).columns
    print(terminal_text(root.name, graves, without_stone, columns))
    print(f"\n  Your page to open and share: {printable(str(out))}\n")


def run_graveyard_command(argv: list[str] | None = None) -> int:
    options = _parser().parse_args(list(argv or []))
    try:
        _run(options)
    except GraveyardError as exc:
        _tell(str(exc))
        return EXIT_ERROR
    return EXIT_OK
