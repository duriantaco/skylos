"""Secure multi-format test coverage report parsers.

Supports LCOV, Cobertura XML, JaCoCo XML, Go coverprofile, and OpenCover XML
using the Python standard library only.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from xml.parsers import expat

from skylos.coverage.models import ParsedCoverage
from skylos.coverage.paths import RepoPathResolver

MAX_REPORT_BYTES = 100 * 1024 * 1024
_MAX_GO_EXPANDED_LINES = 2_000_000
_JACOCO_DOCTYPE = ("report", "report.dtd", "-//JACOCO//DTD Report 1.1//EN")
_GO_LINE_RE = re.compile(
    r"(?P<file>.+):(?P<start_line>[0-9]+)\.(?P<start_col>[0-9]+),"
    r"(?P<end_line>[0-9]+)\.(?P<end_col>[0-9]+)\s+(?P<statements>[0-9]+)\s+(?P<count>[0-9]+)"
)


def _read_report_bytes(path: Path) -> bytes:
    if not path.exists():
        raise ValueError("Coverage report not found")
    if not path.is_file():
        raise ValueError("Coverage report is not a regular file")
    size = path.stat().st_size
    if size > MAX_REPORT_BYTES:
        raise ValueError(
            f"Coverage report exceeds {MAX_REPORT_BYTES // (1024 * 1024)} MB limit"
        )
    with path.open("rb") as stream:
        data = stream.read(MAX_REPORT_BYTES + 1)
    if len(data) > MAX_REPORT_BYTES:
        raise ValueError(
            f"Coverage report exceeds {MAX_REPORT_BYTES // (1024 * 1024)} MB limit"
        )
    return data


class _CoverageXMLBuilder(ET.TreeBuilder):
    jacoco_doctype = False

    def start(self, tag: str, attrs: dict[str, str]) -> ET.Element:
        return super().start(tag.rsplit("}", 1)[-1], attrs)

    def doctype(self, name, system, public, has_internal_subset):
        if has_internal_subset or (name, system, public) != _JACOCO_DOCTYPE:
            raise ValueError("Refused XML coverage report with DOCTYPE/ENTITY")
        self.jacoco_doctype = True


def _parse_xml_root(data: bytes) -> ET.Element:
    target = _CoverageXMLBuilder()
    parser = expat.ParserCreate(namespace_separator="}")
    parser.StartElementHandler = target.start
    parser.EndElementHandler = lambda tag: target.end(tag.rsplit("}", 1)[-1])
    parser.CharacterDataHandler = target.data
    parser.StartDoctypeDeclHandler = target.doctype
    # The JaCoCo declaration is only metadata. The parser never loads a DTD.
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    parser.ExternalEntityRefHandler = lambda *_: 0
    try:
        parser.Parse(data, True)
    except (expat.ExpatError, LookupError) as exc:
        raise ValueError(f"Malformed XML coverage report: {exc}") from exc
    root = target.close()
    if target.jacoco_doctype and root.tag != "report":
        raise ValueError("JaCoCo DOCTYPE requires a report root element")
    return root


def _parse_int(raw: str | None, field: str, *, minimum: int = 0) -> int:
    if raw is not None and raw.isascii() and raw.isdecimal():
        value = int(raw)
        if value >= minimum:
            return value
    raise ValueError(f"Invalid {field}: expected an integer >= {minimum}")


def _record_line(
    parsed: ParsedCoverage,
    resolver: RepoPathResolver,
    raw_path: str,
    line_no: int,
    hits: int,
    *,
    source_roots: tuple[str, ...] = (),
) -> None:
    rel = resolver.resolve(raw_path, source_roots=source_roots)
    if rel is None:
        if raw_path not in parsed.unresolved_paths:
            parsed.unresolved_paths.append(raw_path)
        return
    parsed.add_line(rel, line_no, hits)


def _parse_lcov_da(line: str, report_line: int) -> tuple[int, int]:
    parts = line[3:].split(",")
    if len(parts) not in (2, 3):
        raise ValueError(f"Invalid LCOV DA record at line {report_line}")
    return (
        _parse_int(parts[0], f"LCOV source line at line {report_line}", minimum=1),
        _parse_int(parts[1], f"LCOV hit count at line {report_line}"),
    )


def _open_lcov_record(current_file: str | None, line: str, report_line: int) -> str:
    filename = line[3:].strip()
    if current_file is not None or not filename:
        raise ValueError(f"Invalid LCOV source record at line {report_line}")
    return filename


def _parse_lcov(
    lines: list[str], resolver: RepoPathResolver, parsed: ParsedCoverage
) -> None:
    current_file: str | None = None
    for report_line, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if line.startswith(("SF:", "KF:")):
            current_file = _open_lcov_record(current_file, line, report_line)
        elif line == "end_of_record":
            if current_file is None:
                raise ValueError(
                    f"LCOV end_of_record has no source at line {report_line}"
                )
            current_file = None
        elif line.startswith("DA:"):
            if current_file is None:
                raise ValueError(f"LCOV DA record has no source at line {report_line}")
            line_no, hits = _parse_lcov_da(line, report_line)
            _record_line(parsed, resolver, current_file, line_no, hits)
    if current_file is not None:
        raise ValueError("LCOV source record is missing end_of_record")


def _parse_cobertura_class(
    cls: ET.Element,
    source_roots: tuple[str, ...],
    resolver: RepoPathResolver,
    parsed: ParsedCoverage,
) -> None:
    lines = cls.findall("./lines/line")
    if not lines:
        return
    filename = cls.get("filename", "").strip()
    if not filename:
        raise ValueError("Cobertura class coverage is missing a filename")
    for line_elem in lines:
        num = _parse_int(line_elem.get("number"), "Cobertura line number", minimum=1)
        hits = _parse_int(line_elem.get("hits"), "Cobertura hit count")
        _record_line(parsed, resolver, filename, num, hits, source_roots=source_roots)


def _parse_cobertura(
    root: ET.Element, resolver: RepoPathResolver, parsed: ParsedCoverage
) -> None:
    source_roots = tuple(
        elem.text.strip()
        for elem in root.findall("./sources/source")
        if elem.text and elem.text.strip()
    )
    for cls in root.findall(".//class"):
        _parse_cobertura_class(cls, source_roots, resolver, parsed)


def _parse_jacoco_sourcefile(
    pkg_name: str,
    sourcefile: ET.Element,
    resolver: RepoPathResolver,
    parsed: ParsedCoverage,
) -> None:
    lines = sourcefile.findall("./line")
    if not lines:
        return
    sf_name = sourcefile.get("name", "").strip()
    if not sf_name:
        raise ValueError("JaCoCo sourcefile coverage is missing a name")
    raw_path = f"{pkg_name}/{sf_name}" if pkg_name else sf_name
    for line_elem in lines:
        num = _parse_int(line_elem.get("nr"), "JaCoCo line number", minimum=1)
        missed = _parse_int(line_elem.get("mi"), "JaCoCo missed instruction count")
        covered = _parse_int(line_elem.get("ci"), "JaCoCo covered instruction count")
        if missed or covered:
            _record_line(parsed, resolver, raw_path, num, covered)


def _parse_jacoco(
    root: ET.Element, resolver: RepoPathResolver, parsed: ParsedCoverage
) -> None:
    for pkg in root.findall(".//package"):
        pkg_name = (pkg.attrib.get("name") or "").strip("/")
        for sourcefile in pkg.findall("./sourcefile"):
            _parse_jacoco_sourcefile(pkg_name, sourcefile, resolver, parsed)


def _opencover_files(root: ET.Element) -> dict[str, str]:
    file_map: dict[str, str] = {}
    for entry in root.findall(".//Files/File"):
        uid = entry.get("uid")
        filename = entry.get("fullPath", "").strip()
        if not uid or not filename:
            raise ValueError("OpenCover File is missing a UID or full path")
        if file_map.setdefault(uid, filename) != filename:
            raise ValueError(f"OpenCover has conflicting paths for file UID {uid}")
    return file_map


def _parse_opencover(
    root: ET.Element, resolver: RepoPathResolver, parsed: ParsedCoverage
) -> None:
    file_map = _opencover_files(root)
    for method in root.findall(".//Methods/Method"):
        file_ref = method.find("FileRef")
        method_path = (
            file_map.get(file_ref.get("uid", "")) if file_ref is not None else None
        )
        for seq in method.findall("./SequencePoints/SequencePoint"):
            uid = seq.get("fileid", "0")
            raw_path = file_map.get(uid)
            if uid == "0":
                raw_path = seq.get("url") or method_path
            if not raw_path:
                raise ValueError(f"OpenCover SequencePoint has unknown file UID {uid}")
            line = _parse_int(seq.get("sl"), "OpenCover line number", minimum=1)
            hits = _parse_int(seq.get("vc"), "OpenCover visit count")
            _record_line(parsed, resolver, raw_path, line, hits)


@dataclass(frozen=True)
class GoBlock:
    path: str
    start: tuple[int, int]
    end: tuple[int, int]
    statements: int
    hits: int


def go_coverprofile_blocks(lines: Iterable[str]) -> Iterator[GoBlock]:
    """Keep byte columns so consumers can distinguish blocks on the same line."""
    records = iter(lines)
    if next(records, "").strip() not in {"mode: set", "mode: count", "mode: atomic"}:
        raise ValueError("Invalid Go coverprofile mode")
    expanded_lines = 0
    for report_line, raw_line in enumerate(records, start=2):
        line = raw_line.strip()
        if not line:
            continue
        match = _GO_LINE_RE.fullmatch(line)
        if not match:
            raise ValueError(f"Invalid Go coverprofile record at line {report_line}")
        start = _parse_int(match.group("start_line"), "Go block start line", minimum=1)
        end = _parse_int(match.group("end_line"), "Go block end line", minimum=start)
        first = (start, int(match["start_col"]))
        last = (end, int(match["end_col"]))
        if not first[1] or not last[1] or last < first:
            raise ValueError(f"Invalid Go coverprofile span at line {report_line}")
        expanded_lines += end - start + 1
        if expanded_lines > _MAX_GO_EXPANDED_LINES:
            raise ValueError("Too many line entries in Go coverprofile blocks")
        yield GoBlock(
            match["file"], first, last, int(match["statements"]), int(match["count"])
        )


def _parse_go_coverprofile(
    lines: list[str], resolver: RepoPathResolver, parsed: ParsedCoverage
) -> None:
    block_hits: dict[str, dict[int, int]] = {}
    for block in go_coverprofile_blocks(lines):
        hits_by_line = block_hits.setdefault(block.path, {})
        for line_no in range(block.start[0], block.end[0] + 1):
            hits_by_line[line_no] = max(hits_by_line.get(line_no, 0), block.hits)
    for raw_file, hits_by_line in block_hits.items():
        for line_no, hits in hits_by_line.items():
            _record_line(parsed, resolver, raw_file, line_no, hits)


def _parse_xml_report(
    data: bytes, resolver: RepoPathResolver, parsed: ParsedCoverage
) -> str:
    root = _parse_xml_root(data)
    dispatch = {
        "coverage": ("cobertura", _parse_cobertura),
        "report": ("jacoco", _parse_jacoco),
        "CoverageSession": ("opencover", _parse_opencover),
    }
    entry = dispatch.get(root.tag)
    if entry is None:
        raise ValueError(f"Unsupported XML coverage report root <{root.tag}>")
    fmt, parser_fn = entry
    parser_fn(root, resolver, parsed)
    return fmt


def _detect_and_parse(
    data: bytes, resolver: RepoPathResolver, parsed: ParsedCoverage
) -> str:
    stripped = data.removeprefix(b"\xef\xbb\xbf").lstrip()
    if not stripped:
        raise ValueError("Coverage report is empty")
    if stripped.startswith((b"<", b"\xff\xfe", b"\xfe\xff", b"\x00<")):
        return _parse_xml_report(data, resolver, parsed)

    lines = stripped.decode("utf-8").splitlines()
    if lines and lines[0].strip().startswith("mode:"):
        _parse_go_coverprofile(lines, resolver, parsed)
        return "go-coverprofile"
    if any(
        line.lstrip().startswith(("SF:", "KF:", "TN:", "DA:", "end_of_record"))
        for line in lines[:50]
    ):
        _parse_lcov(lines, resolver, parsed)
        return "lcov"

    raise ValueError(
        "Unrecognized coverage report format "
        "(supported: LCOV, Cobertura XML, JaCoCo XML, Go coverprofile, OpenCover XML)"
    )


def parse_coverage_reports(
    report_paths: list[str | Path],
    project_root: Path,
    *,
    report_root: Path | None = None,
) -> ParsedCoverage:
    """Merge reports found relative to report_root with repo-relative source keys."""
    parsed = ParsedCoverage()
    report_root = report_root or project_root
    resolver = RepoPathResolver(project_root, report_root=report_root)

    for raw in report_paths:
        _merge_report(parsed, report_root / raw, resolver)

    return parsed


def _merge_report(
    parsed: ParsedCoverage, path: Path, resolver: RepoPathResolver
) -> None:
    report = ParsedCoverage()
    try:
        path = path.resolve()
        parsed.report_files.append(str(path))
        fmt = _detect_and_parse(_read_report_bytes(path), resolver, report)
    except (OSError, RuntimeError, ValueError) as exc:
        parsed.errors.append(f"{exc} ({path})")
        return

    if fmt not in parsed.formats:
        parsed.formats.append(fmt)
    if report.unresolved_paths:
        parsed.unresolved_paths.extend(
            name
            for name in report.unresolved_paths
            if name not in parsed.unresolved_paths
        )
        sample = ", ".join(report.unresolved_paths[:3])
        parsed.errors.append(f"{path}: Could not map coverage source paths: {sample}")
    elif not report.files:
        parsed.errors.append(f"{path}: No usable line coverage records")
    for name, coverage in report.files.items():
        if name in parsed.files:
            parsed.files[name].merge(coverage)
        else:
            parsed.files[name] = coverage
