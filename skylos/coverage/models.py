"""Data models for test coverage ingestion and refactor-aware evaluation."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class FileCoverage:
    """Line-level execution counts for one source file."""

    path: str
    lines: dict[int, int] = field(default_factory=dict)

    def merge(self, other: FileCoverage) -> None:
        for line_no, hits in other.lines.items():
            prev = self.lines.get(line_no)
            self.lines[line_no] = hits if prev is None else prev + hits


@dataclass
class ParsedCoverage:
    """Merged results from one or more coverage reports."""

    files: dict[str, FileCoverage] = field(default_factory=dict)
    formats: list[str] = field(default_factory=list)
    report_files: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    unresolved_paths: list[str] = field(default_factory=list)

    def add_line(self, rel_path: str, line_no: int, hits: int) -> None:
        if line_no < 1:
            return
        entry = self.files.get(rel_path)
        if entry is None:
            entry = FileCoverage(path=rel_path)
            self.files[rel_path] = entry
        prev = entry.lines.get(line_no)
        entry.lines[line_no] = max(hits, 0) if prev is None else prev + max(hits, 0)


@dataclass
class RefactorExemptions:
    """Changed lines proven to be moved or behavior-preserving refactors."""

    exempt_lines: dict[str, dict[int, str]] = field(default_factory=dict)
    reason_counts: dict[str, int] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    origins: dict[str, dict[int, tuple[str, int]]] = field(default_factory=dict)

    def add(
        self,
        rel_path: str,
        line_no: int,
        reason: str,
        *,
        origin: tuple[str, int] | None = None,
    ) -> None:
        by_line = self.exempt_lines.setdefault(rel_path, {})
        if line_no in by_line:
            return
        by_line[line_no] = reason
        self.reason_counts[reason] = self.reason_counts.get(reason, 0) + 1
        if origin is not None:
            self.origins.setdefault(rel_path, {})[line_no] = origin

    def reason_for(self, rel_path: str, line_no: int) -> str | None:
        return self.exempt_lines.get(rel_path, {}).get(line_no)

    @property
    def total_lines(self) -> int:
        return sum(len(lines) for lines in self.exempt_lines.values())
