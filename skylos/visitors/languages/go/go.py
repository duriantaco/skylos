import os
import stat
from dataclasses import dataclass
from pathlib import Path

from skylos.analysis.source_limits import (
    SourceFileTooLarge,
    file_size_error,
    read_source_bytes,
)
from skylos.core.safe_cache_io import read_text_no_symlink
from skylos.engines.go_runner import (
    GoEngineError,
    go_inventory_fits,
    run_go_engine_for_module,
    split_go_inventory,
)
from skylos.visitors.base import Definition
from skylos.visitors.languages.go.quality import scan_go_quality, GO_LANG

try:
    from tree_sitter import Parser
except ImportError:
    Parser = None


class _GoDummyVisitor:
    def __init__(self):
        self.is_test_file = False
        self.test_decorated_lines = set()
        self.dataclass_fields = set()
        self.pydantic_models = set()
        self.class_defs = {}
        self.first_read_lineno = {}
        self.framework_decorated_lines = set()


_GO_RULE_REMAP = {
    "SKY-G211": "SKY-D211",  # SQL injection
    "SKY-G212": "SKY-D212",  # Command injection
    "SKY-G215": "SKY-D215",  # Path traversal
    "SKY-G305": "SKY-D215",  # Archive extraction path traversal
    "SKY-G216": "SKY-D216",  # SSRF
    "SKY-G207": "SKY-D207",  # Weak hash MD5
    "SKY-G208": "SKY-D208",  # Weak hash SHA1
    "SKY-G209": "SKY-D250",  # Weak random source
    "SKY-G210": "SKY-D210",  # TLS verification disabled
    "SKY-G221": "SKY-D252",  # Insecure cookie flags
    "SKY-G220": "SKY-D230",  # Open redirect
    "SKY-G226": "SKY-D226",  # XSS: untrusted value marked safe for html/template
    "SKY-G228": "SKY-D228",  # XSS: request input written to an HTML response
}

_go_module_cache = {}
_go_scope_cache = {}
_go_inventory_keys = {}
_go_size_limit_cache = {}


class _InventoryKey(tuple):
    def __new__(cls, paths):
        key = super().__new__(cls, paths)
        key._hash = tuple.__hash__(key)
        return key

    def __hash__(self):
        return self._hash


def _inventory_key(paths):
    # The analyzer passes the same immutable tuple to each file in the scan.
    # Retaining it here also prevents object identifiers from being reused.
    identity = id(paths)
    cached = _go_inventory_keys.get(identity)
    if cached is None:
        cached = (paths, _InventoryKey(paths))
        _go_inventory_keys[identity] = cached
    return cached[1]


def clear_go_cache():
    _go_module_cache.clear()
    _go_scope_cache.clear()
    _go_inventory_keys.clear()
    _go_size_limit_cache.clear()


def get_go_engine_failures():
    failures = []
    for cache_key in sorted(_go_module_cache, key=str):
        entry = _go_module_cache[cache_key]
        failure = entry.get("failure") if isinstance(entry, dict) else None
        if not isinstance(failure, dict):
            continue
        failures.append(
            {
                **failure,
                "files": sorted(str(path) for path in entry.get("files", set())),
            }
        )
    return failures


def get_go_source_size_errors():
    errors = {
        error["file"]: error
        for _, skipped, _ in _go_size_limit_cache.values()
        for error in skipped
    }
    return [errors[path] for path in sorted(errors)]


def _build_module_index(result):
    findings_by_file = {}
    for finding in result.get("findings", []):
        rid = finding.get("rule_id", "")
        if rid in _GO_RULE_REMAP:
            finding["rule_id"] = _GO_RULE_REMAP[rid]
        resolved = Path(finding.get("file", "")).resolve()
        findings_by_file.setdefault(resolved, []).append(finding)

    symbols_data = result.get("symbols")
    defs_by_file = {}
    refs_by_file = {}
    if symbols_data:
        unreachable = {
            d["name"]
            for d in symbols_data.get("defs", [])
            if d.get("reachability") == "unreachable"
        }
        for d in symbols_data.get("defs", []):
            defs_by_file.setdefault(d.get("file"), []).append(d)
        for r in symbols_data.get("refs", []):
            if r.get("name") not in unreachable:
                refs_by_file.setdefault(r.get("file"), []).append(r)

    return {
        "findings_by_file": findings_by_file,
        "defs_by_file": defs_by_file,
        "refs_by_file": refs_by_file,
    }


def _failed_module_entry(module_root, error):
    return {
        "index": _build_module_index({"findings": [], "symbols": None}),
        "failure": {
            "module_root": str(module_root),
            "error_type": type(error).__name__,
            "reason": str(error) or type(error).__name__,
        },
        "files": set(),
    }


def _record_module_failure(module_root, file_path, error):
    resolved_root = Path(module_root).resolve()
    key = ("invalid_scope", str(resolved_root))
    entry = _go_module_cache.setdefault(key, _failed_module_entry(resolved_root, error))
    entry["files"].add(str(Path(file_path)))


def _get_module_entry(module_root, file_path=None, *, source_files=None, stamp=None):
    resolved_root = Path(module_root).resolve()
    key = str(resolved_root)
    if source_files is not None:
        key = (key, _inventory_key(source_files))
    if stamp is not None:
        key = (key, stamp)
    if key not in _go_module_cache:
        try:
            if source_files is None:
                result = run_go_engine_for_module(resolved_root)
            else:
                result = run_go_engine_for_module(
                    resolved_root, source_files=source_files
                )
            if not isinstance(result, dict):
                raise TypeError("Go engine returned a non-object result")
            _go_module_cache[key] = {
                "index": _build_module_index(result),
                "failure": None,
                "files": set(),
            }
        except Exception as e:
            if os.getenv("SKYLOS_DEBUG"):
                print(f"Go analysis failed: {e}")
            _go_module_cache[key] = _failed_module_entry(resolved_root, e)
    entry = _go_module_cache[key]
    if file_path is not None:
        entry["files"].add(str(Path(file_path)))
    return entry


def _convert_file_symbols(raw_defs, raw_refs, file_path):
    file_str = str(file_path)
    defs = []
    for d in raw_defs:
        defn = Definition(
            name=d["name"],
            t=d["type"],
            filename=file_path,
            line=d.get("line", 0),
        )
        defn.is_exported = d.get("is_exported", False)
        defn.go_proven_unused_test_helper = (
            d["type"] in {"function", "method"}
            and file_str.endswith("_test.go")
            and not defn.is_exported
            and d.get("reachability") == "unreachable"
        )
        if defn.is_exported or d.get("reachability") == "reachable":
            defn.references = 1
        defs.append(defn)

    refs = [(r["name"], r["file"]) for r in raw_refs]
    return defs, refs


@dataclass(frozen=True)
class GoFileFacts:
    """One file's share of the module engine output.

    The scan process owns the module cache and its failure and size reports,
    so it collects these and hands them to the process that scans the file.
    """

    safe: bool = True
    findings: tuple = ()
    defs: tuple = ()
    refs: tuple = ()
    module_root: str | None = None


def collect_go_file_facts(file_path, *, go_scan_scope=None, max_file_bytes=0):
    file_path = Path(file_path)

    module_root = _find_module_root(file_path)
    legacy_project = module_root is None

    if legacy_project:
        module_root = file_path.parent

    source_files = None
    scope_error = None
    if go_scan_scope is not None:
        try:
            module_root, source_files = _scoped_go_context(
                file_path, module_root, go_scan_scope, legacy_project=legacy_project
            )
        except GoEngineError as error:
            scope_error = error

    if not _is_safe_go_file(file_path, module_root):
        return GoFileFacts(safe=False)
    if scope_error is not None:
        # Without a valid inventory the module is not analysed; report it
        # like an engine failure and keep this file's own checks.
        _record_module_failure(module_root, file_path, scope_error)
        return GoFileFacts(module_root=str(module_root))

    source_files, stamp = _size_limited_go_sources(
        module_root, source_files, max_file_bytes, reuse=go_scan_scope is not None
    )
    index = _get_module_entry(
        module_root, file_path, source_files=source_files, stamp=stamp
    )["index"]
    resolved_file = file_path.resolve()
    return GoFileFacts(
        findings=tuple(index["findings_by_file"].get(resolved_file, ())),
        defs=tuple(index["defs_by_file"].get(str(resolved_file), ())),
        refs=tuple(index["refs_by_file"].get(str(resolved_file), ())),
        module_root=str(module_root),
    )


def scan_go_file(file_path, cfg, *, go_scan_scope=None, max_file_bytes=0, go_facts=None):
    file_path = Path(file_path)
    if go_facts is None:
        go_facts = collect_go_file_facts(
            file_path, go_scan_scope=go_scan_scope, max_file_bytes=max_file_bytes
        )
    # Facts may come from another process, so check the path again here.
    if not go_facts.safe or not _is_safe_go_file(file_path, go_facts.module_root):
        return _empty_go_scan_result(cfg)

    is_generated = _is_generated_go_file(file_path)
    file_findings = list(go_facts.findings)

    if is_generated:
        defs, refs = [], []
    else:
        defs, refs = _convert_file_symbols(
            go_facts.defs, go_facts.refs, str(file_path.resolve())
        )

    quality_findings = []
    if not is_generated:
        quality_findings = _go_quality_findings(file_path, max_file_bytes)

    return (
        defs,  # 0: definitions
        refs,  # 1: references
        set(),  # 2: dynamic refs
        set(),  # 3: exports
        _GoDummyVisitor(),  # 4: test_flags
        _GoDummyVisitor(),  # 5: framework_flags
        quality_findings,  # 6: quality findings
        file_findings,  # 7: danger/security findings
        [],  # 8: pro_finds
        None,  # 9: pattern_tracker
        None,  # 10: empty_file_finding
        cfg,  # 11: config
        [],  # 12: raw_imports
    )


def _go_quality_findings(file_path, max_file_bytes):
    """Tree-sitter quality checks on the source, read within the byte limit."""
    if Parser is None or GO_LANG is None:
        return []
    source = read_source_bytes(file_path, max_file_bytes)
    if source is None:
        return []
    try:
        tree = Parser(GO_LANG).parse(source)
        return scan_go_quality(tree.root_node, source, str(file_path))
    except Exception:
        if os.getenv("SKYLOS_DEBUG"):
            import traceback

            print(f"Go quality scan failed for {file_path}: {traceback.format_exc()}")
        return []


def _empty_go_scan_result(cfg):
    return (
        [],  # 0: definitions
        [],  # 1: references
        set(),  # 2: dynamic refs
        set(),  # 3: exports
        _GoDummyVisitor(),  # 4: test_flags
        _GoDummyVisitor(),  # 5: framework_flags
        [],  # 6: quality findings
        [],  # 7: danger/security findings
        [],  # 8: pro_finds
        None,  # 9: pattern_tracker
        None,  # 10: empty_file_finding
        cfg,  # 11: config
        [],  # 12: raw_imports
    )


def _is_safe_go_file(file_path, module_root):
    try:
        if file_path.is_symlink():
            return False
        resolved_file = file_path.resolve()
        resolved_root = Path(module_root).resolve()
        resolved_file.relative_to(resolved_root)
        return True
    except (OSError, ValueError):
        return False


def _find_module_root(file_path):
    current = Path(file_path).parent
    while current != current.parent:
        if (current / "go.mod").exists():
            return current
        current = current.parent
    return None


def _go_module_sources(root):
    # Match the directories pruned by the native analyzer and symbols walker.
    skipped = {"vendor", "node_modules", "testdata"}
    for directory, dirs, names in os.walk(root):
        dirs[:] = [
            name for name in dirs if not name.startswith(".") and name not in skipped
        ]
        for name in names:
            if not name.endswith(".go"):
                continue
            path = Path(directory) / name
            try:
                if stat.S_ISREG(path.lstat().st_mode):
                    yield str(path)
            except OSError:
                continue


def _measure_go_sources(candidates, max_file_bytes):
    """Split sources at the byte limit and stamp each with its size and mtime."""
    admitted, skipped, stamps = [], [], []
    for path in candidates:
        try:
            metadata = os.lstat(path)
        except OSError:
            admitted.append(path)
            continue
        stamps.append((path, metadata.st_size, metadata.st_mtime_ns))
        if stat.S_ISREG(metadata.st_mode) and metadata.st_size > max_file_bytes:
            error = SourceFileTooLarge(metadata.st_size, max_file_bytes)
            skipped.append(file_size_error(path, error))
        else:
            admitted.append(path)
    return admitted, skipped, _InventoryKey(stamps)


def _size_limited_go_sources(module_root, source_files, max_file_bytes, *, reuse):
    """Admit module sources within the byte limit.

    Also returns a stamp of the measured sources for the module cache key. A
    scan clears these caches when it starts. A standalone call has no scan
    to bound their lifetime, so it measures the files again, and the stamp
    keeps an earlier result for the same admitted files from being reused
    after any of them changed.
    """
    if not max_file_bytes:
        return source_files, None
    root = Path(module_root).resolve()
    scope_key = None if source_files is None else _inventory_key(source_files)
    key = (str(root), scope_key, max_file_bytes)
    if not reuse or key not in _go_size_limit_cache:
        candidates = _go_module_sources(root) if source_files is None else source_files
        admitted, skipped, stamp = _measure_go_sources(candidates, max_file_bytes)
        selected = source_files
        if skipped:
            selected = tuple(sorted(admitted))
            if source_files is None and not go_inventory_fits(selected):
                # The engine's own walk would parse the skipped files. Each
                # batch keeps its packages whole, and the engine treats
                # packages outside its inventory as incomplete, so their
                # links are handled conservatively.
                selected = split_go_inventory(selected)
        _go_size_limit_cache[key] = (selected, skipped, stamp)
    selected, _, stamp = _go_size_limit_cache[key]
    return selected, stamp


def _admitted_go_sources(root, paths):
    admitted = set()
    for value in paths:
        path = Path(value)
        if not path.is_absolute() or path.suffix != ".go":
            raise ValueError("invalid file")
        current = root
        for part in path.relative_to(root).parts:
            current /= part
            if current.is_symlink():
                raise ValueError("symlink source")
        if not path.is_file() or path.resolve() != path:
            raise ValueError("non-regular source")
        admitted.add(path)
    return frozenset(admitted)


def _scoped_go_context(file_path, module_root, scope, *, legacy_project=False):
    """Admit workspace siblings only through the caller's source inventory."""
    try:
        root, paths = scope
        root = Path(root).resolve(strict=True)
        if not root.is_dir() or not isinstance(paths, tuple):
            raise ValueError("invalid inventory")
        file_path = Path(file_path).absolute()
        if len(paths) > 32768:
            raise ValueError("oversized source inventory")
        cache_key = (str(root), _inventory_key(paths))
        admitted = _go_scope_cache.get(cache_key)
        if admitted is None:
            admitted = _admitted_go_sources(root, paths)
            _go_scope_cache[cache_key] = admitted
        if file_path not in admitted:
            raise ValueError("file is outside admitted inventory")

        workspace = _scoped_workspace_root(file_path, root)
        engine_root = workspace or (root if legacy_project else Path(module_root).resolve())
        if workspace is None and not legacy_project:
            # This change admits workspace context only. The ordinary module
            # scanner retains its existing invocation and discovery policy.
            return engine_root, None
        engine_root.relative_to(root)
        selected_key = ("selected", cache_key, str(engine_root))
        selected = _go_scope_cache.get(selected_key)
        if selected is None:
            selected = tuple(
                sorted(
                    {str(path) for path in admitted if path.is_relative_to(engine_root)}
                )
            )
            _go_scope_cache[selected_key] = selected
        return engine_root, selected
    except (OSError, TypeError, ValueError) as exc:
        raise GoEngineError("Invalid admitted Go source scope") from exc


def _scoped_workspace_root(file_path, scan_root):
    workspace = os.getenv("GOWORK", "")
    if workspace == "off":
        return None
    if workspace:
        path = Path(workspace)
        if not path.is_absolute() or path.is_symlink() or not path.is_file():
            return None
        candidate = path.parent.resolve()
        return candidate if candidate.is_relative_to(scan_root) else None
    current = Path(file_path).parent
    while current.is_relative_to(scan_root):
        path = current / "go.work"
        if path.exists() or path.is_symlink():
            return current if path.is_file() and not path.is_symlink() else None
        if current == scan_root:
            break
        current = current.parent
    return None


def _is_generated_go_file(file_path: Path) -> bool:
    if file_path.name.endswith(".pb.go"):
        return True
    prefix = read_text_no_symlink(
        file_path, max_bytes=4096, encoding="utf-8", errors="ignore", prefix=True
    )
    if prefix is None:
        return False
    normalized = prefix.lower()
    return "code generated" in normalized and "do not edit" in normalized
