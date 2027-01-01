from __future__ import annotations

from pathlib import Path

from skylos.core.safe_cache_io import read_text_no_symlink, source_file_max_bytes

from .core import scan_symbols
from .danger import scan_danger
from .quality import scan_quality


class DummyVisitor:
    def __init__(self) -> None:
        self.is_test_file: bool = False
        self.test_decorated_lines: set[int] = set()
        self.dataclass_fields: set[str] = set()
        self.pydantic_models: set[str] = set()
        self.class_defs: dict = {}
        self.first_read_lineno: dict = {}
        self.framework_decorated_lines: set[int] = set()
        self.detected_frameworks: set[str] = set()
        self.csharp_reference_context: dict[str, list[dict]] = {}


def _empty_result(config: dict) -> tuple:
    return (
        [],
        [],
        set(),
        set(),
        DummyVisitor(),
        DummyVisitor(),
        [],
        [],
        [],
        None,
        None,
        config,
        [],
    )


def scan_csharp_file(
    file_path: str,
    config: dict | None = None,
    *,
    enable_quality_rules: bool = True,
    enable_danger_rules: bool = True,
    route_facts=None,
) -> tuple:
    if config is None:
        config = {}

    try:
        path = Path(file_path)
        if path.suffix.lower() != ".cs":
            raise ValueError("unsupported C# path")
        source = read_text_no_symlink(
            path,
            max_bytes=source_file_max_bytes(),
            encoding="utf-8",
            errors="ignore",
        )
        if source is None:
            raise OSError("unreadable or oversized C# source file")
    except Exception:
        return _empty_result(config)

    visitor = DummyVisitor()
    defs, refs, raw_imports = scan_symbols(
        str(path), source, reference_context=visitor.csharp_reference_context
    )
    findings = (
        scan_danger(str(path), source, route_facts=route_facts)
        if enable_danger_rules
        else []
    )
    quality_findings = scan_quality(str(path), source) if enable_quality_rules else []

    return (
        defs,
        refs,
        set(),
        set(),
        visitor,
        visitor,
        quality_findings,
        findings,
        [],
        None,
        None,
        config,
        raw_imports,
    )


__all__ = ["scan_csharp_file"]
