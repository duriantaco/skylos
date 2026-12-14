"""What the configuration of a Rails app allows."""

from __future__ import annotations

import re
from collections.abc import Callable
from functools import cached_property
from pathlib import PurePath

_REDIRECT_SETTING = re.compile(
    r"^[^#\n]*\braise_on_open_redirects\s*=\s*(true|false)", re.MULTILINE
)
_REDIRECT_ACTION = re.compile(
    r"^[^#\n]*\baction_on_open_redirect\s*=\s*:(\w+)", re.MULTILINE
)
_DEFAULTS = re.compile(r"^[^#\n]*\bload_defaults[ (]+[\"']?(\d+)", re.MULTILINE)
_FIRST_PROTECTED_RAILS = 7


class Settings:
    def __init__(self, paths: list[str], text: Callable[[str], str]):
        self._paths = paths
        self._text = text

    def allow_open_redirects(self, path: str) -> bool:
        """Whether the Rails app around ``path`` sends visitors to other hosts."""
        for folder in PurePath(path).parents:
            settings = self._by_app.get(folder)
            if settings is not None:
                return _open_redirects(settings)
        return False

    @cached_property
    def _by_app(self) -> dict[PurePath, str]:
        """The configuration text of each Rails app, by its folder."""
        apps = {
            PurePath(path).parents[1]
            for path in self._paths
            if PurePath(path).parts[-2:] == ("config", "application.rb")
        }
        return {
            app: "\n".join(
                self._text(path)
                for path in self._paths
                if app / "config" in PurePath(path).parents
            )
            for app in apps
        }


def _open_redirects(settings: str) -> bool:
    action = _REDIRECT_ACTION.findall(settings)
    if action:
        return action[-1] != "raise"
    explicit = _REDIRECT_SETTING.findall(settings)
    if explicit:
        return "true" not in explicit
    defaults = _DEFAULTS.findall(settings)
    return not defaults or int(defaults[-1]) < _FIRST_PROTECTED_RAILS
