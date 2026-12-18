"""Tool configuration files that a build, lint or test tool loads by name.

Nothing imports these files: the tool finds them by file name and reads their
default export. Dead-code analysis treats them as roots and keeps their
default export alive.
"""

from __future__ import annotations

import os

_ALL_CONFIG_EXTS = ("js", "mjs", "cjs", "ts", "mts", "cts")
_SOURCE_CONFIG_EXTS = (*_ALL_CONFIG_EXTS, "jsx", "tsx")

_RUNNER_CONFIG_TOOLS = ("playwright", "tsup", "tsdown")
_TOOL_CONFIG_TOOLS = (
    "vitest",
    "jest",
    "eslint",
    "vite",
    "playwright",
    "next",
    "postcss",
    "tailwind",
    "tsup",
    "tsdown",
    "rollup",
    "rolldown",
    "webpack",
    "babel",
    "prettier",
    "drizzle",
    "prisma",
)

# Test runners and bundlers whose configs also name further entry files.
RUNNER_CONFIG_FILES = frozenset(
    {
        f"{tool}.config.{ext}"
        for tool in _RUNNER_CONFIG_TOOLS
        for ext in _ALL_CONFIG_EXTS
    }
    | {f"vitest.workspace.{ext}" for ext in _ALL_CONFIG_EXTS}
)

TOOL_CONFIG_FILES = frozenset(
    {"tsconfig.ts"}
    | {f"source.config.{ext}" for ext in _SOURCE_CONFIG_EXTS}
    | {
        f"{tool}.config.{ext}"
        for tool in _TOOL_CONFIG_TOOLS
        for ext in _ALL_CONFIG_EXTS
    }
    | {f"vitest.workspace.{ext}" for ext in _ALL_CONFIG_EXTS}
)


def is_tool_config_file(path: str | os.PathLike[str]) -> bool:
    basename = os.path.basename(path)
    return basename in TOOL_CONFIG_FILES or basename in RUNNER_CONFIG_FILES
