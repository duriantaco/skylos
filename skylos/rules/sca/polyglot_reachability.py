"""Static import and call-site reachability for npm, Go, and Rust SCA findings.

Complement to ca9 (which handles PyPI reachability). Uses bounded, symlink-safe
static analysis with zero external dependencies and fail-closed soundness:
malicious packages are never enriched with reachability verdicts, and transitive
dependencies without direct imports stay ``unknown`` rather than ``not_imported``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tomllib

TIER_USED = "used"
TIER_IMPORTED = "imported"
TIER_NOT_IMPORTED = "not_imported"
TIER_UNREACHABLE = "unreachable"
TIER_UNKNOWN = "unknown"

MAX_CALL_SITES = 5
_MAX_FILES = 5000
_MAX_FILE_BYTES = 512 * 1024

_SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".next",
        ".nuxt",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        "dist",
        "build",
        "out",
        "target",
        "vendor",
        "coverage",
        "htmlcov",
    }
)

_JS_SUFFIXES = frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"})
_JS_DECL_SUFFIXES = (".d.ts", ".d.mts", ".d.cts")
_TEST_DIR_NAMES = frozenset({"test", "tests", "__tests__", "__mocks__", "e2e", "benches", "examples"})

_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_LINE_COMMENT_RE = re.compile(r"//[^\n]*")

# JS/TS import/require patterns
_JS_IMPORT_FROM_RE = re.compile(
    r"""(?m)^\s*import\s+(?!type\b)(?P<clause>[^;\n]+?)\s+from\s+['"](?P<spec>[^'"]+)['"]"""
)
_JS_SIDE_EFFECT_IMPORT_RE = re.compile(
    r"""(?m)^\s*import\s+['"](?P<spec>[^'"]+)['"]"""
)
_JS_REEXPORT_FROM_RE = re.compile(
    r"""(?m)^\s*export\s+(?!type\b)(?:\*(?:\s+as\s+\w+)?|\{[^}]*\})\s+from\s+['"](?P<spec>[^'"]+)['"]"""
)
_JS_REQUIRE_BIND_RE = re.compile(
    r"""(?:const|let|var)\s+(?P<lhs>\{[^}]+\}|[A-Za-z_$][\w$]*)\s*=\s*require\(\s*['"](?P<spec>[^'"]+)['"]\s*\)"""
)
_JS_REQUIRE_BARE_RE = re.compile(r"""require\(\s*['"](?P<spec>[^'"]+)['"]\s*\)""")
_JS_DYNAMIC_IMPORT_RE = re.compile(r"""import\(\s*['"](?P<spec>[^'"]+)['"]\s*\)""")

# Go import patterns
_GO_IMPORT_SINGLE_RE = re.compile(
    r"""(?m)^\s*import\s+(?:(?P<alias>[A-Za-z_]\w*|\.|_)\s+)?"(?P<path>[^"]+)" """.rstrip()
)
_GO_IMPORT_GROUP_RE = re.compile(r"""(?s)\bimport\s*\((?P<body>[^)]*)\)""")
_GO_IMPORT_LINE_RE = re.compile(
    r"""(?m)^\s*(?:(?P<alias>[A-Za-z_]\w*|\.|_)\s+)?"(?P<path>[^"]+)" """.rstrip()
)
_GO_MAJOR_SUFFIX_RE = re.compile(r"^v\d+$")

# Rust import patterns
_RUST_USE_RE = re.compile(
    r"""(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+(?:::\s*)?(?P<crate>[A-Za-z_]\w*)\s*(?:::\s*(?P<rest>[^;]+))?;"""
)
_RUST_EXTERN_RE = re.compile(
    r"""(?m)^\s*(?:pub\s+)?extern\s+crate\s+(?P<crate>[A-Za-z_]\w*)(?:\s+as\s+(?P<alias>[A-Za-z_]\w*))?\s*;"""
)
_RUST_QUALIFIED_CALL_RE = re.compile(
    r"""(?<![A-Za-z0-9_:])(?P<crate>[A-Za-z_]\w*)::(?P<path>[A-Za-z_][\w:]*)\s*(?:::<[^>]*>)?\s*\("""
)
_RUST_SKIP_PREFIXES = frozenset({"std", "core", "alloc", "self", "super", "crate"})


@dataclass
class _PackageUsage:
    prod_import_sites: list[dict[str, object]] = field(default_factory=list)
    prod_call_sites: list[dict[str, object]] = field(default_factory=list)
    test_import_sites: list[dict[str, object]] = field(default_factory=list)
    imported_as: list[str] = field(default_factory=list)
    side_effect_imported: bool = False

    def add_import(self, rel: str, line: int, alias: str | None, *, is_test: bool) -> None:
        bucket = self.test_import_sites if is_test else self.prod_import_sites
        if len(bucket) < MAX_CALL_SITES:
            site = {"file": rel, "line": line}
            if site not in bucket:
                bucket.append(site)
        if alias and not is_test and alias not in self.imported_as and len(self.imported_as) < 8:
            self.imported_as.append(alias)

    def add_call(self, rel: str, line: int) -> None:
        if len(self.prod_call_sites) < MAX_CALL_SITES:
            site = {"file": rel, "line": line}
            if site not in self.prod_call_sites:
                self.prod_call_sites.append(site)


@dataclass
class _EcosystemScan:
    usage: dict[str, _PackageUsage] = field(default_factory=dict)
    complete: bool = True
    files_scanned: int = 0
    prod_deps: set[str] = field(default_factory=set)
    dev_deps: set[str] = field(default_factory=set)

    def get(self, pkg: str) -> _PackageUsage:
        entry = self.usage.get(pkg)
        if entry is None:
            entry = _PackageUsage()
            self.usage[pkg] = entry
        return entry


def _strip_c_comments(source: str) -> str:
    def _preserve_newlines(match: re.Match[str]) -> str:
        return "\n" * match.group(0).count("\n")

    without_blocks = _BLOCK_COMMENT_RE.sub(_preserve_newlines, source)
    return _LINE_COMMENT_RE.sub("", without_blocks)


def _line_number(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _is_test_path(rel_posix: str) -> bool:
    pure = PurePosixPath(rel_posix)
    parts = [p.lower() for p in pure.parts]
    if any(part in _TEST_DIR_NAMES for part in parts[:-1]):
        return True
    name = parts[-1] if parts else ""
    if name.endswith("_test.go") or name.endswith("_test.rs"):
        return True
    if ".test." in name or ".spec." in name:
        return True
    return False


def _iter_safe_files(
    root: Path, suffixes: frozenset[str], *, exclude_suffixes: tuple[str, ...] = ()
) -> tuple[list[tuple[Path, str]], bool]:
    """Walk ``root`` without following symlinks, returning ``(files, complete)``."""
    results: list[tuple[Path, str]] = []
    complete = True
    try:
        resolved_root = root.resolve()
    except OSError:
        return results, False

    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in _SKIP_DIRS and not (Path(dirpath) / d).is_symlink()
        )
        for fname in sorted(filenames):
            lower = fname.lower()
            if exclude_suffixes and lower.endswith(exclude_suffixes):
                continue
            if Path(lower).suffix not in suffixes:
                continue
            full = Path(dirpath) / fname
            try:
                st = full.lstat()
            except OSError:
                complete = False
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if st.st_size > _MAX_FILE_BYTES:
                complete = False
                continue
            if len(results) >= _MAX_FILES:
                return results, False
            rel = full.relative_to(resolved_root).as_posix()
            results.append((full, rel))
    return results, complete


def _read_text_safe(path: Path) -> str | None:
    try:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _npm_package_name(specifier: str) -> str | None:
    spec = specifier.strip()
    if not spec or spec.startswith((".", "/", "#", "node:", "http:", "https:", "data:")):
        return None
    if spec.startswith("@"):
        parts = spec.split("/")
        if len(parts) < 2 or not parts[1]:
            return None
        return f"{parts[0]}/{parts[1]}"
    return spec.split("/", 1)[0]


def _parse_js_clause_bindings(clause: str) -> list[str]:
    names: list[str] = []
    cleaned = clause.strip()
    if not cleaned:
        return names
    # Handle namespace import: `* as ns`
    for m in re.finditer(r"\*\s+as\s+([A-Za-z_$][\w$]*)", cleaned):
        names.append(m.group(1))
    # Handle named imports: `{ a, b as c }`
    brace = re.search(r"\{([^}]*)\}", cleaned)
    if brace:
        for item in brace.group(1).split(","):
            part = item.strip()
            if not part or part.startswith("type "):
                continue
            if " as " in part:
                alias = part.split(" as ", 1)[1].strip()
            else:
                alias = part
            if re.fullmatch(r"[A-Za-z_$][\w$]*", alias):
                names.append(alias)
        cleaned = cleaned[: brace.start()] + cleaned[brace.end() :]
    # Handle default import before comma
    default_part = cleaned.split(",", 1)[0].strip()
    if default_part and re.fullmatch(r"[A-Za-z_$][\w$]*", default_part):
        names.append(default_part)
    return names


def _parse_require_lhs_bindings(lhs: str) -> list[str]:
    text = lhs.strip()
    if text.startswith("{") and text.endswith("}"):
        names: list[str] = []
        for item in text[1:-1].split(","):
            part = item.strip()
            if not part:
                continue
            if ":" in part:
                alias = part.split(":", 1)[1].strip().split("=", 1)[0].strip()
            else:
                alias = part.split("=", 1)[0].strip()
            if re.fullmatch(r"[A-Za-z_$][\w$]*", alias):
                names.append(alias)
        return names
    return [text] if re.fullmatch(r"[A-Za-z_$][\w$]*", text) else []


def _record_js_call_sites(
    cleaned: str,
    rel: str,
    bindings_by_pkg: dict[str, set[str]],
    import_lines: set[int],
    scan: _EcosystemScan,
) -> None:
    for pkg, aliases in bindings_by_pkg.items():
        if not aliases:
            continue
        pattern = re.compile(
            r"(?<![A-Za-z0-9_$.])(?:"
            + "|".join(re.escape(a) for a in sorted(aliases))
            + r")(?:\.[A-Za-z_$][\w$]*)*\s*\("
        )
        entry = scan.get(pkg)
        for m in pattern.finditer(cleaned):
            line = _line_number(cleaned, m.start())
            if line in import_lines:
                continue
            entry.add_call(rel, line)
            if len(entry.prod_call_sites) >= MAX_CALL_SITES:
                break


def _read_npm_manifests(root: Path) -> tuple[set[str], set[str]]:
    prod: set[str] = set()
    dev: set[str] = set()
    pkg_json = root / "package.json"
    text = _read_text_safe(pkg_json)
    if not text:
        return prod, dev
    try:
        data = json.loads(text)
    except ValueError:
        return prod, dev
    if not isinstance(data, dict):
        return prod, dev
    for section in ("dependencies", "optionalDependencies", "peerDependencies"):
        block = data.get(section)
        if isinstance(block, dict):
            prod.update(k for k in block if isinstance(k, str))
    dev_block = data.get("devDependencies")
    if isinstance(dev_block, dict):
        dev.update(k for k in dev_block if isinstance(k, str) and k not in prod)
    return prod, dev


def _record_npm_imports(
    cleaned: str, rel: str, is_test: bool, scan: _EcosystemScan
) -> tuple[dict[str, set[str]], set[int]]:
    bindings_by_pkg: dict[str, set[str]] = {}
    import_lines: set[int] = set()
    for regex, parser in (
        (_JS_IMPORT_FROM_RE, _parse_js_clause_bindings),
        (_JS_REQUIRE_BIND_RE, _parse_require_lhs_bindings),
    ):
        group_name = "clause" if regex is _JS_IMPORT_FROM_RE else "lhs"
        for m in regex.finditer(cleaned):
            pkg = _npm_package_name(m.group("spec"))
            if not pkg:
                continue
            line = _line_number(cleaned, m.start())
            import_lines.add(line)
            aliases = parser(m.group(group_name))
            scan.get(pkg).add_import(rel, line, aliases[0] if aliases else None, is_test=is_test)
            if not is_test:
                bindings_by_pkg.setdefault(pkg, set()).update(aliases)

    for regex, mark_call, is_side_effect in (
        (_JS_SIDE_EFFECT_IMPORT_RE, True, True),
        (_JS_REEXPORT_FROM_RE, False, False),
        (_JS_REQUIRE_BARE_RE, False, False),
        (_JS_DYNAMIC_IMPORT_RE, True, False),
    ):
        for m in regex.finditer(cleaned):
            pkg = _npm_package_name(m.group("spec"))
            if not pkg:
                continue
            line = _line_number(cleaned, m.start())
            if regex in (_JS_SIDE_EFFECT_IMPORT_RE, _JS_REEXPORT_FROM_RE):
                import_lines.add(line)
            entry = scan.get(pkg)
            entry.add_import(rel, line, None, is_test=is_test)
            if mark_call and not is_test:
                if is_side_effect:
                    entry.side_effect_imported = True
                entry.add_call(rel, line)
    return bindings_by_pkg, import_lines


def _scan_npm(root: Path) -> _EcosystemScan:
    scan = _EcosystemScan()
    scan.prod_deps, scan.dev_deps = _read_npm_manifests(root)
    files, complete = _iter_safe_files(root, _JS_SUFFIXES, exclude_suffixes=_JS_DECL_SUFFIXES)
    scan.complete = complete

    for full, rel in files:
        raw = _read_text_safe(full)
        if raw is None:
            scan.complete = False
            continue
        scan.files_scanned += 1
        cleaned = _strip_c_comments(raw)
        is_test = _is_test_path(rel)
        bindings_by_pkg, import_lines = _record_npm_imports(cleaned, rel, is_test, scan)
        if not is_test and bindings_by_pkg:
            _record_js_call_sites(cleaned, rel, bindings_by_pkg, import_lines, scan)

    return scan


def _read_go_mod(root: Path) -> set[str]:
    direct: set[str] = set()
    text = _read_text_safe(root / "go.mod")
    if not text:
        return direct
    in_block = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if in_block or line.startswith("require "):
            is_indirect = "// indirect" in line
            body = line[len("require ") :].strip() if line.startswith("require ") else line
            body = body.split("//", 1)[0].strip()
            parts = body.split()
            if parts and not is_indirect:
                direct.add(parts[0])
    return direct


def _go_default_ident(import_path: str) -> str:
    parts = [p for p in import_path.split("/") if p]
    if not parts:
        return ""
    last = parts[-1]
    if _GO_MAJOR_SUFFIX_RE.match(last) and len(parts) >= 2:
        last = parts[-2]
    if "-" in last:
        return last.rsplit("-", 1)[-1]
    return last


def _scan_go_file(
    cleaned: str, rel: str, sorted_mods: list[str], scan: _EcosystemScan
) -> None:
    is_test = _is_test_path(rel)
    imports: list[tuple[str | None, str, int]] = [
        (m.group("alias"), m.group("path"), _line_number(cleaned, m.start()))
        for m in _GO_IMPORT_SINGLE_RE.finditer(cleaned)
    ]
    for grp in _GO_IMPORT_GROUP_RE.finditer(cleaned):
        base_offset = grp.start("body")
        for m in _GO_IMPORT_LINE_RE.finditer(grp.group("body")):
            imports.append(
                (m.group("alias"), m.group("path"), _line_number(cleaned, base_offset + m.start()))
            )

    idents_by_mod: dict[str, set[str]] = {}
    for alias, imp_path, line in imports:
        matched_mod = next(
            (mod for mod in sorted_mods if imp_path == mod or imp_path.startswith(mod + "/")),
            None,
        )
        if not matched_mod:
            continue
        entry = scan.get(matched_mod)
        ident = alias if alias and alias not in {".", "_"} else _go_default_ident(imp_path)
        entry.add_import(rel, line, ident or None, is_test=is_test)
        if not is_test:
            if alias == "_":
                entry.side_effect_imported = True
                entry.add_call(rel, line)
            elif ident:
                idents_by_mod.setdefault(matched_mod, set()).add(ident)

    if is_test or not idents_by_mod:
        return
    for mod, idents in idents_by_mod.items():
        pat = re.compile(
            r"(?<![A-Za-z0-9_.])(?:"
            + "|".join(re.escape(i) for i in sorted(idents))
            + r")\.[A-Za-z_]\w*\s*\("
        )
        entry = scan.get(mod)
        for m in pat.finditer(cleaned):
            entry.add_call(rel, _line_number(cleaned, m.start()))
            if len(entry.prod_call_sites) >= MAX_CALL_SITES:
                break


def _scan_go(root: Path, target_modules: set[str]) -> _EcosystemScan:
    scan = _EcosystemScan()
    scan.prod_deps = _read_go_mod(root)
    files, complete = _iter_safe_files(root, frozenset({".go"}))
    scan.complete = complete
    sorted_mods = sorted(target_modules, key=len, reverse=True)
    for full, rel in files:
        raw = _read_text_safe(full)
        if raw is None:
            scan.complete = False
            continue
        scan.files_scanned += 1
        _scan_go_file(_strip_c_comments(raw), rel, sorted_mods, scan)
    return scan


def _normalize_rust_crate(name: str) -> str:
    return name.strip().lower().replace("-", "_")


def _read_cargo_toml(root: Path) -> tuple[set[str], set[str]]:
    prod: set[str] = set()
    dev: set[str] = set()
    text = _read_text_safe(root / "Cargo.toml")
    if not text:
        return prod, dev
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError):
        return prod, dev
    if not isinstance(data, dict):
        return prod, dev
    deps = data.get("dependencies")
    if isinstance(deps, dict):
        prod.update(_normalize_rust_crate(k) for k in deps if isinstance(k, str))
    dev_deps = data.get("dev-dependencies")
    if isinstance(dev_deps, dict):
        dev.update(
            _normalize_rust_crate(k)
            for k in dev_deps
            if isinstance(k, str) and _normalize_rust_crate(k) not in prod
        )
    return prod, dev


def _rust_cfg_test_lines(cleaned: str) -> set[int]:
    """Return 1-based line numbers inside ``#[cfg(test)]`` items."""
    test_lines: set[int] = set()
    lines = cleaned.splitlines()
    idx = 0
    while idx < len(lines):
        if "#[cfg(test)]" in lines[idx]:
            start = idx
            depth = 0
            seen_brace = False
            while idx < len(lines):
                line = lines[idx]
                test_lines.add(idx + 1)
                depth += line.count("{") - line.count("}")
                if "{" in line:
                    seen_brace = True
                idx += 1
                if seen_brace and depth <= 0:
                    break
                if not seen_brace and ";" in line and idx > start + 1:
                    break
        else:
            idx += 1
    return test_lines


def _record_rust_imports(
    cleaned: str,
    rel: str,
    target_crates: set[str],
    file_is_test: bool,
    cfg_test_lines: set[int],
    scan: _EcosystemScan,
) -> tuple[dict[str, set[str]], set[int]]:
    aliases_by_crate: dict[str, set[str]] = {}
    use_lines: set[int] = set()
    for m in _RUST_USE_RE.finditer(cleaned):
        crate = _normalize_rust_crate(m.group("crate"))
        if crate in _RUST_SKIP_PREFIXES or crate not in target_crates:
            continue
        line = _line_number(cleaned, m.start())
        use_lines.add(line)
        is_test = file_is_test or line in cfg_test_lines
        rest = (m.group("rest") or "").strip()
        scan.get(crate).add_import(rel, line, crate, is_test=is_test)
        if not is_test:
            aliases_by_crate.setdefault(crate, set()).add(crate)
            for sym in re.findall(r"\b([A-Za-z_]\w*)\b", rest):
                if sym not in {"self", "as"}:
                    aliases_by_crate[crate].add(sym)

    for m in _RUST_EXTERN_RE.finditer(cleaned):
        crate = _normalize_rust_crate(m.group("crate"))
        if crate not in target_crates:
            continue
        line = _line_number(cleaned, m.start())
        use_lines.add(line)
        is_test = file_is_test or line in cfg_test_lines
        alias = m.group("alias") or crate
        scan.get(crate).add_import(rel, line, alias, is_test=is_test)
        if not is_test:
            aliases_by_crate.setdefault(crate, set()).add(alias)

    for m in _RUST_QUALIFIED_CALL_RE.finditer(cleaned):
        crate = _normalize_rust_crate(m.group("crate"))
        if crate not in target_crates:
            continue
        line = _line_number(cleaned, m.start())
        is_test = file_is_test or line in cfg_test_lines
        entry = scan.get(crate)
        entry.add_import(rel, line, crate, is_test=is_test)
        if not is_test:
            entry.add_call(rel, line)

    return aliases_by_crate, use_lines


def _record_rust_call_sites(
    cleaned: str,
    rel: str,
    aliases_by_crate: dict[str, set[str]],
    use_lines: set[int],
    cfg_test_lines: set[int],
    scan: _EcosystemScan,
) -> None:
    for crate, aliases in aliases_by_crate.items():
        pat = re.compile(
            r"(?<![A-Za-z0-9_:])(?:"
            + "|".join(re.escape(a) for a in sorted(aliases))
            + r")(?:::[A-Za-z_]\w*)*(?:::<[^>]*>)?\s*\("
        )
        entry = scan.get(crate)
        for m in pat.finditer(cleaned):
            line = _line_number(cleaned, m.start())
            if line in use_lines or line in cfg_test_lines:
                continue
            entry.add_call(rel, line)
            if len(entry.prod_call_sites) >= MAX_CALL_SITES:
                break


def _scan_rust(root: Path, target_crates: set[str]) -> _EcosystemScan:
    scan = _EcosystemScan()
    scan.prod_deps, scan.dev_deps = _read_cargo_toml(root)
    files, complete = _iter_safe_files(root, frozenset({".rs"}))
    scan.complete = complete
    for full, rel in files:
        raw = _read_text_safe(full)
        if raw is None:
            scan.complete = False
            continue
        scan.files_scanned += 1
        cleaned = _strip_c_comments(raw)
        file_is_test = _is_test_path(rel)
        cfg_test_lines = _rust_cfg_test_lines(cleaned) if not file_is_test else set()
        aliases_by_crate, use_lines = _record_rust_imports(
            cleaned, rel, target_crates, file_is_test, cfg_test_lines, scan
        )
        if not file_is_test and aliases_by_crate:
            _record_rust_call_sites(
                cleaned, rel, aliases_by_crate, use_lines, cfg_test_lines, scan
            )
    return scan


def _apply_reachability(
    finding: dict,
    pkg_key: str,
    scan: _EcosystemScan,
    *,
    ecosystem_label: str,
) -> None:
    meta = finding.setdefault("metadata", {})
    if meta.get("malicious") is True:
        return
    usage = scan.usage.get(pkg_key)

    if usage and usage.prod_call_sites:
        meta["reachability_verdict"] = "reachable"
        meta["reachability_tier"] = TIER_USED
        if usage.side_effect_imported and not usage.imported_as:
            meta["reachability_reason"] = (
                f"{ecosystem_label} package is side-effect imported in production code"
            )
        else:
            meta["reachability_reason"] = (
                f"{ecosystem_label} package is imported and called in production code"
            )
        meta["reachability_call_sites"] = list(usage.prod_call_sites[:MAX_CALL_SITES])
        if usage.imported_as:
            meta["reachability_imported_as"] = list(usage.imported_as)
        return

    if usage and usage.prod_import_sites:
        meta["reachability_verdict"] = "inconclusive"
        meta["reachability_tier"] = TIER_IMPORTED
        meta["reachability_reason"] = (
            f"{ecosystem_label} package is imported in production code"
        )
        meta["reachability_call_sites"] = list(usage.prod_import_sites[:MAX_CALL_SITES])
        if usage.imported_as:
            meta["reachability_imported_as"] = list(usage.imported_as)
        return

    if scan.complete and scan.files_scanned > 0:
        if pkg_key in scan.dev_deps and pkg_key not in scan.prod_deps:
            meta["reachability_verdict"] = "unreachable_static"
            meta["reachability_tier"] = TIER_UNREACHABLE
            meta["reachability_reason"] = (
                f"Direct dev-only {ecosystem_label} dependency; not imported in production code"
            )
            return
        if pkg_key in scan.prod_deps:
            meta["reachability_verdict"] = "unreachable_static"
            meta["reachability_tier"] = TIER_NOT_IMPORTED
            if usage and usage.test_import_sites:
                meta["reachability_reason"] = (
                    f"Direct {ecosystem_label} dependency imported only in test files; "
                    "not imported in production code"
                )
            else:
                meta["reachability_reason"] = (
                    f"Direct {ecosystem_label} dependency not imported in scanned production files"
                )
            return

    meta["reachability_verdict"] = "inconclusive"
    meta["reachability_tier"] = TIER_UNKNOWN
    if pkg_key not in scan.prod_deps and pkg_key not in scan.dev_deps:
        meta["reachability_reason"] = (
            f"Transitive {ecosystem_label} dependency; indirect use by direct dependencies cannot be ruled out statically"
        )
    else:
        meta["reachability_reason"] = (
            f"Incomplete {ecosystem_label} source scan; static reachability could not be proven"
        )


def enrich_polyglot_reachability(findings: list[dict], repo_path: Path) -> list[dict]:
    """Enrich npm, Go, and Rust (crates.io) SCA findings with static reachability."""
    npm_findings: list[dict] = []
    go_findings: list[dict] = []
    rust_findings: list[dict] = []

    for finding in findings:
        meta = finding.get("metadata") or {}
        if meta.get("malicious") is True:
            continue
        if not meta.get("package_name"):
            continue
        eco = str(meta.get("ecosystem") or "")
        if eco.lower() == "npm":
            npm_findings.append(finding)
        elif eco.lower() == "go":
            go_findings.append(finding)
        elif eco.lower() == "crates.io":
            rust_findings.append(finding)

    if npm_findings:
        npm_scan = _scan_npm(repo_path)
        for finding in npm_findings:
            pkg = str((finding.get("metadata") or {}).get("package_name") or "")
            _apply_reachability(finding, pkg, npm_scan, ecosystem_label="npm")

    if go_findings:
        from skylos.rules.sca.go_vta_reachability import enrich_go_vta_reachability

        vta_decided = enrich_go_vta_reachability(go_findings, repo_path)
        fallback_go = [f for i, f in enumerate(go_findings) if i not in vta_decided]
        if fallback_go:
            go_mods = {
                str((f.get("metadata") or {}).get("package_name") or "")
                for f in fallback_go
                if (f.get("metadata") or {}).get("package_name")
            }
            go_scan = _scan_go(repo_path, go_mods)
            for finding in fallback_go:
                mod = str((finding.get("metadata") or {}).get("package_name") or "")
                _apply_reachability(finding, mod, go_scan, ecosystem_label="Go")

    if rust_findings:
        rust_crates = {
            _normalize_rust_crate(str((f.get("metadata") or {}).get("package_name") or ""))
            for f in rust_findings
            if (f.get("metadata") or {}).get("package_name")
        }
        rust_scan = _scan_rust(repo_path, rust_crates)
        for finding in rust_findings:
            crate = _normalize_rust_crate(
                str((finding.get("metadata") or {}).get("package_name") or "")
            )
            _apply_reachability(finding, crate, rust_scan, ecosystem_label="Rust")

    return findings
