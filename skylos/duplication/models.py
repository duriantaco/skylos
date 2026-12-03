"""Data models for multi-language copy-paste duplication detection."""

from __future__ import annotations

from dataclasses import dataclass, field


class DuplicationLimitExceeded(RuntimeError):
    """A complete duplication assessment exceeded its matching budget."""


@dataclass(frozen=True)
class TokenizedFile:
    """Normalized token stream and line metadata for one source file."""

    path: str
    family: str
    tokens: tuple[str, ...]
    lines: tuple[int, ...]
    meaningful_lines: frozenset[int]


@dataclass(frozen=True)
class DuplicateBlock:
    """A maximal duplicated token sequence shared between two locations."""

    file_a: str
    start_a: int
    end_a: int
    file_b: str
    start_b: int
    end_b: int
    lines: int
    tokens: int
    family: str

    def to_dict(self) -> dict[str, object]:
        return {
            "file_a": self.file_a,
            "start_a": self.start_a,
            "end_a": self.end_a,
            "file_b": self.file_b,
            "start_b": self.start_b,
            "end_b": self.end_b,
            "lines": self.lines,
            "tokens": self.tokens,
            "family": self.family,
        }


@dataclass
class DuplicationMatchResult:
    """All duplicated lines per file and maximal duplicate blocks."""

    duplicated_lines: dict[str, set[int]] = field(default_factory=dict)
    blocks: list[DuplicateBlock] = field(default_factory=list)
    used_rust: bool = False
