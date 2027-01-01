from __future__ import annotations

from skylos.core.safe_cache_io import read_bytes_no_symlink, source_file_max_bytes

from .core import JavaCore
from .danger import scan_danger
from .quality import scan_quality


class DummyVisitor:
    """Placeholder visitor for non-Python files to satisfy the pipeline tuple format."""

    def __init__(self) -> None:
        self.is_test_file: bool = False
        self.test_decorated_lines: set[int] = set()
        self.dataclass_fields: set[str] = set()
        self.pydantic_models: set[str] = set()
        self.class_defs: dict = {}
        self.first_read_lineno: dict = {}
        self.framework_decorated_lines: set[int] = set()
        self.detected_frameworks: set[str] = set()


def scan_java_file(
    file_path: str,
    config: dict | None = None,
    *,
    enable_quality_rules: bool = True,
    enable_danger_rules: bool = True,
) -> tuple:
    if config is None:
        config = {}

    try:
        source = read_bytes_no_symlink(file_path, max_bytes=source_file_max_bytes())
        if source is None:
            raise OSError("unreadable or oversized Java source file")
    except Exception:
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
        )

    complexity_limit: int = config.get("complexity", 10)

    lang_overrides: dict = config.get("languages", {}).get("java", {})
    complexity_limit = lang_overrides.get("complexity", complexity_limit)

    core = JavaCore(file_path, source)
    core.scan()

    d_findings: list[dict] = (
        scan_danger(core.root_node, file_path, lang=core.lang)
        if enable_danger_rules
        else []
    )
    q_findings: list[dict] = (
        scan_quality(
            core.root_node,
            source,
            file_path,
            threshold=complexity_limit,
            lang=core.lang,
        )
        if enable_quality_rules
        else []
    )

    return (
        core.defs,
        core.refs,
        set(),
        set(),
        DummyVisitor(),
        DummyVisitor(),
        q_findings,
        d_findings,
        [],
        None,
        None,
        config,
        core.raw_imports,
    )
