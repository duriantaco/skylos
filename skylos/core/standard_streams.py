"""Make piped input and output work on any code page.

A redirected stream uses the machine's code page. On most Windows setups that
is not UTF-8, so printing a check mark raises ``UnicodeEncodeError``, and a
payload an agent pipes in as UTF-8 is misread. Consoles are left alone, and so
is every stream that already uses UTF-8.
"""

from __future__ import annotations

import codecs
import os
import sys
from typing import Any

_ERROR_HANDLER = "skylos_plain_text"
# Python picks the second one for redirected output on Windows. Both raise for
# a character the code page does not have.
_DEFAULT_ERROR_HANDLERS = {"strict", "surrogateescape"}
_PLAIN = {
    "✓": "OK",
    "✔": "OK",
    "✗": "x",
    "✘": "x",
    "⚠": "!",
    "•": "*",
    "‧": "*",
    "·": "-",
    "→": "->",
    "…": "...",
    "—": "-",
    "–": "-",
}


def _plain_text(error: UnicodeError) -> tuple[str, int]:
    if not isinstance(error, UnicodeEncodeError):
        raise error
    missing = error.object[error.start : error.end]
    return "".join(_PLAIN.get(char, "?") for char in missing), error.end


def prepare_standard_streams() -> None:
    codecs.register_error(_ERROR_HANDLER, _plain_text)
    if not os.environ.get("PYTHONIOENCODING") and _is_piped(sys.stdin):
        _reconfigure(sys.stdin, encoding="utf-8")
    if getattr(sys.stdout, "errors", None) in _DEFAULT_ERROR_HANDLERS:
        _reconfigure(sys.stdout, errors=_ERROR_HANDLER)


def _is_piped(stream: Any) -> bool:
    try:
        return not stream.isatty()
    except (AttributeError, ValueError):
        return False


def _reconfigure(stream: Any, **settings: str) -> None:
    if _uses_utf8(stream):
        return
    try:
        stream.reconfigure(**settings)
    except (AttributeError, ValueError, OSError):
        # A replaced or already closed stream keeps its own settings.
        return


def _uses_utf8(stream: Any) -> bool:
    try:
        return codecs.lookup(stream.encoding).name == "utf-8"
    except (AttributeError, LookupError, TypeError):
        return True
