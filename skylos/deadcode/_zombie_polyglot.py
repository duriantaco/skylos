"""Go, TypeScript/JS, and Rust extractors for test-only zombie dead code."""

from __future__ import annotations

import json
import re
from pathlib import Path

from skylos.deadcode._zombie_common import (
    IDENT_RE,
    KIND_CLASS,
    KIND_FUNCTION,
    KIND_METHOD,
    LANG_GO,
    LANG_RUST,
    LANG_TYPESCRIPT,
    ExtractedProject,
    ProdSymbol,
    brace_block_end,
    is_test_file,
    line_of_offset,
    mask_span,
    read_text_safe,
    rel_str,
    strip_c_noise,
    strip_rust_noise,
)
from skylos.visitors.languages.rust.test_regions import test_byte_ranges

_GO_FUNC_RE = re.compile(
    r"^[ \t]*func[ \t]+(?:\((?P<recv>[^)\n]*)\)[ \t]*)?(?P<name>[A-Za-z_]\w*)[ \t]*(?:\[[^\]\n]*\])?[ \t]*\(",
    re.MULTILINE,
)
_TS_FUNC_RE = re.compile(
    r"^[ \t]*(?P<export>export[ \t]+(?:default[ \t]+)?)?(?:async[ \t]+)?function[ \t]+(?P<name>[A-Za-z_$][\w$]*)[ \t]*(?:<[^>\n]*>)?[ \t]*\(",
    re.MULTILINE,
)
_TS_CLASS_RE = re.compile(
    r"^[ \t]*(?P<export>export[ \t]+(?:default[ \t]+)?)?(?:abstract[ \t]+)?class[ \t]+(?P<name>[A-Za-z_$][\w$]*)\b",
    re.MULTILINE,
)
_TS_CONST_FN_RE = re.compile(
    r"^[ \t]*(?P<export>export[ \t]+)?(?:const|let|var)[ \t]+(?P<name>[A-Za-z_$][\w$]*)[ \t]*(?::[^=\n]+)?=[ \t]*"
    r"(?:(?:async[ \t]+)?(?:\([^)\n]*\)|[A-Za-z_$][\w$]*)[ \t]*=>|(?:async[ \t]+)?function\b)",
    re.MULTILINE,
)
_TS_METHOD_RE = re.compile(
    r"^[ \t]*(?:public[ \t]+|private[ \t]+|protected[ \t]+)?(?:static[ \t]+)?(?:async[ \t]+)?(?P<name>[A-Za-z_$][\w$]*)[ \t]*(?:<[^>\n]*>)?[ \t]*\([^)\n]*\)[ \t]*(?::[^{;\n]+)?\{",
    re.MULTILINE,
)
_TS_SKIP_METHOD_NAMES = frozenset(
    {
        "constructor",
        "if",
        "for",
        "while",
        "switch",
        "catch",
        "try",
        "else",
        "return",
        "render",
        "toString",
        "toJSON",
        "valueOf",
        "connectedCallback",
        "disconnectedCallback",
        "ngOnInit",
        "ngOnDestroy",
        "componentDidMount",
        "componentWillUnmount",
    }
)
_TS_LOCAL_EXPORT_LIST_RE = re.compile(
    r"^[ \t]*export[ \t]+(?:\{[^}\n]*\}|(?:default|=)[ \t]+[A-Za-z_$][\w$]*)[ \t]*;?",
    re.MULTILINE,
)
_RUST_FN_RE = re.compile(
    r"^[ \t]*(?P<vis>pub(?:[ \t]*\([^)\n]*\))?[ \t]+)?(?:async[ \t]+)?(?:unsafe[ \t]+)?(?:const[ \t]+)?(?:extern[ \t]+\"[^\"\n]*\"[ \t]+)?fn[ \t]+(?P<name>[A-Za-z_]\w*)",
    re.MULTILINE,
)
_RUST_STRUCT_RE = re.compile(
    r"^[ \t]*(?P<vis>pub(?:[ \t]*\([^)\n]*\))?[ \t]+)?(?:struct|enum)[ \t]+(?P<name>[A-Za-z_]\w*)",
    re.MULTILINE,
)
_RUST_TRAIT_IMPL_RE = re.compile(
    r"\b(?:trait[ \t]+[A-Za-z_]\w*|impl(?:[ \t]*<[^>\n]{0,200}>)?[ \t]+[^;{\n]+\bfor\b)"
)
_NON_NEWLINE_BYTE = re.compile(rb"[^\n]")
_GO_STDLIB_METHODS = frozenset(
    {
        "Read",
        "Write",
        "Close",
        "Error",
        "String",
        "ServeHTTP",
        "MarshalJSON",
        "UnmarshalJSON",
        "MarshalText",
        "UnmarshalText",
        "Less",
        "Len",
        "Swap",
        "Format",
        "GoString",
        "Scan",
        "Value",
        "Unwrap",
        "Is",
        "As",
    }
)
_TS_ROUTE_PATTERNS = re.compile(
    r"\b(?:app|router|server|fastify|hono)\.(?:get|post|put|patch|delete|use|all|route|listen)\s*\("
)
_TS_ENTRY_STEMS = frozenset({"index", "server", "app", "main", "cli"})
_TS_ENTRY_FORMAT_GROUPS = (
    frozenset({".mts", ".mjs"}),
    frozenset({".cts", ".cjs"}),
    frozenset({".ts", ".tsx", ".js", ".jsx"}),
)
_TS_ENTRY_SUFFIXES = frozenset().union(*_TS_ENTRY_FORMAT_GROUPS)
_TS_ENTRY_FORMAT_BY_SUFFIX = {
    suffix: group
    for group in _TS_ENTRY_FORMAT_GROUPS
    for suffix in group
}
_TS_ENTRY_NAMES = frozenset(
    f"{stem}{suffix}"
    for stem in _TS_ENTRY_STEMS
    for suffix in _TS_ENTRY_SUFFIXES
)
_TS_ROOT_NAMES = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "default", "handler", "main"}
)


def _record_go_func(
    match: re.Match,
    cleaned: str,
    top_masked: list[str],
    meta: tuple[Path, str, bool],
    out: ExtractedProject,
) -> None:
    path, rel, is_main = meta
    brace_pos = cleaned.find("{", match.end())
    if brace_pos < 0:
        return
    name = match.group("name")
    recv = (match.group("recv") or "").strip()
    end_pos = brace_block_end(cleaned, brace_pos)
    start_line = line_of_offset(cleaned, match.start())
    end_line = line_of_offset(cleaned, end_pos)
    body = cleaned[brace_pos : end_pos + 1]
    mask_span(top_masked, match.start(), end_pos)

    is_exported = bool(name) and name[0].isupper()
    is_pub_api = (is_exported and not is_main) or (
        bool(recv) and name in _GO_STDLIB_METHODS
    )
    key = f"go:{rel}:{name}:{start_line}"
    out.symbols[key] = ProdSymbol(
        key=key,
        name=name,
        simple_name=name,
        kind=KIND_METHOD if recv else KIND_FUNCTION,
        language=LANG_GO,
        file=str(path),
        line=start_line,
        end_line=end_line,
        loc=max(1, end_line - start_line + 1),
        is_public_api=is_pub_api,
        is_prod_root=is_pub_api or name in {"main", "init"},
        is_private=not is_exported,
        body_tokens=set(IDENT_RE.findall(body)) - {name},
    )


def extract_go_file(path: Path, root: Path, out: ExtractedProject) -> None:
    raw = read_text_safe(path)
    if raw is None:
        out.incomplete_languages.add(LANG_GO)
        return
    rel = rel_str(path, root)
    cleaned = strip_c_noise(raw)
    if is_test_file(path, root):
        out.test_file_tokens[rel] = set(IDENT_RE.findall(cleaned))
        return

    out.prod_file_paths.add(rel)
    pkg_match = re.search(r"^[ \t]*package[ \t]+([A-Za-z_]\w*)", cleaned, re.MULTILINE)
    is_main = (pkg_match.group(1) if pkg_match else "") == "main"
    top_masked = list(cleaned)
    meta = (path, rel, is_main)
    for m in _GO_FUNC_RE.finditer(cleaned):
        _record_go_func(m, cleaned, top_masked, meta, out)
    out.prod_top_tokens[rel] = set(IDENT_RE.findall("".join(top_masked)))


def _collect_pkg_exports(obj: object, entry_paths: set[str]) -> None:
    if isinstance(obj, str):
        entry_paths.add(obj.strip().lstrip("./"))
    elif isinstance(obj, dict):
        for v in obj.values():
            _collect_pkg_exports(v, entry_paths)
    elif isinstance(obj, list):
        for v in obj:
            _collect_pkg_exports(v, entry_paths)


def ts_library_profile(root: Path) -> tuple[bool, set[str]]:
    raw = read_text_safe(root / "package.json")
    if not raw:
        return False, set()
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        return False, set()
    if not isinstance(data, dict):
        return False, set()

    entry_paths: set[str] = set()
    for field_name in (
        "main",
        "module",
        "browser",
        "types",
        "typings",
        "exports",
        "bin",
    ):
        if field_name in data:
            _collect_pkg_exports(data[field_name], entry_paths)
    has_lib_fields = bool(data.get("exports") or data.get("main") or data.get("module"))
    return (data.get("private") is not True) and has_lib_fields, entry_paths


def _record_ts_class_methods(
    owner: ProdSymbol,
    body_start: int,
    body_end: int,
    cleaned: str,
    out: ExtractedProject,
) -> None:
    inner = cleaned[body_start + 1 : body_end]
    initializers = list(inner)
    for mm in _TS_METHOD_RE.finditer(inner):
        mname = mm.group("name")
        if mname in _TS_SKIP_METHOD_NAMES:
            continue
        abs_brace = body_start + mm.end()
        end_pos = brace_block_end(cleaned, abs_brace)
        mask_span(initializers, mm.start(), end_pos - body_start - 1)
        start_line = line_of_offset(cleaned, body_start + 1 + mm.start())
        end_line = line_of_offset(cleaned, end_pos)
        mbody = cleaned[abs_brace : end_pos + 1]
        key = f"{owner.key}.{mname}:{start_line}"
        out.symbols[key] = ProdSymbol(
            key=key,
            name=f"{owner.name}.{mname}",
            simple_name=mname,
            kind=KIND_METHOD,
            language=LANG_TYPESCRIPT,
            file=owner.file,
            line=start_line,
            end_line=end_line,
            loc=max(1, end_line - start_line + 1),
            is_public_api=False,
            is_prod_root=False,
            is_private=mname.startswith("_"),
            body_tokens=set(IDENT_RE.findall(mbody)) - {mname},
        )
    owner.body_tokens = set(IDENT_RE.findall("".join(initializers))) - {owner.name}


def _ts_decl_body(cleaned: str, match: re.Match) -> tuple[int, int, str]:
    brace_pos = cleaned.find("{", match.end())
    if brace_pos >= 0:
        end = brace_block_end(cleaned, brace_pos)
        return brace_pos, end, cleaned[brace_pos : end + 1]
    newline = cleaned.find("\n", match.end())
    end = newline if newline >= 0 else len(cleaned) - 1
    return brace_pos, end, cleaned[match.end() : end + 1]


def _has_local_ts_methods(kind: str, is_pub_scope: bool, header: str) -> bool:
    return kind == KIND_CLASS and not is_pub_scope and not (
        " extends " in header or " implements " in header
    )


def _record_ts_decl(
    match: re.Match,
    cleaned: str,
    top_masked: list[str],
    meta: tuple[Path, str, str, bool, bool, bool],
    out: ExtractedProject,
) -> None:
    path, rel, kind, is_pub_scope, is_entry_file, has_routes = meta
    name = match.group("name")
    is_exported = bool(match.group("export"))
    brace_pos, end_pos, body = _ts_decl_body(cleaned, match)
    start_line = line_of_offset(cleaned, match.start())
    end_line = line_of_offset(cleaned, end_pos)
    mask_span(top_masked, match.start(), end_pos)

    is_pub_api = is_exported and is_pub_scope
    is_root = (
        is_pub_api
        or (is_entry_file and has_routes and is_exported)
        or name in _TS_ROOT_NAMES
    )
    header = cleaned[match.start() : brace_pos]
    extract_methods = brace_pos >= 0 and _has_local_ts_methods(kind, is_pub_scope, header)
    key = f"ts:{rel}:{name}:{start_line}"
    symbol = ProdSymbol(
        key=key,
        name=name,
        simple_name=name,
        kind=kind,
        language=LANG_TYPESCRIPT,
        file=str(path),
        line=start_line,
        end_line=end_line,
        loc=max(1, end_line - start_line + 1),
        is_public_api=is_pub_api,
        is_prod_root=is_root,
        is_private=not is_exported,
        body_tokens=set()
        if extract_methods
        else (set(IDENT_RE.findall(body)) - {name}),
    )
    out.symbols[key] = symbol
    if extract_methods:
        _record_ts_class_methods(symbol, brace_pos, end_pos, cleaned, out)


def _is_existing_entry_file(root: Path, normalized: str) -> bool:
    ep_path = Path(normalized)
    if ep_path.is_absolute():
        return False
    try:
        return (root / ep_path).is_file()
    except OSError:
        return False


def _ts_matches_entry_path(
    rel: str, entry_paths: set[str], *, root: Path | None = None
) -> bool:
    if rel in entry_paths:
        return True
    rel_path = Path(rel)
    rel_stem = rel_path.with_suffix("").as_posix()
    rel_group = _TS_ENTRY_FORMAT_BY_SUFFIX.get(rel_path.suffix.lower())
    for ep in entry_paths:
        normalized = ep.replace("\\", "/")
        if normalized == rel:
            return True
        ep_path = Path(normalized)
        if (
            rel_group is not None
            and ep_path.suffix.lower() in rel_group
            and ep_path.with_suffix("").as_posix() == rel_stem
        ):
            if root is not None and _is_existing_entry_file(root, normalized):
                continue
            return True
    return False


def extract_ts_file(
    path: Path,
    root: Path,
    *,
    is_library: bool,
    entry_paths: set[str],
    out: ExtractedProject,
) -> None:
    raw = read_text_safe(path)
    if raw is None:
        out.incomplete_languages.add(LANG_TYPESCRIPT)
        return
    rel = rel_str(path, root)
    cleaned = strip_c_noise(raw)
    if is_test_file(path, root):
        out.test_file_tokens[rel] = set(IDENT_RE.findall(cleaned))
        return

    out.prod_file_paths.add(rel)
    matches_entry_path = _ts_matches_entry_path(rel, entry_paths, root=root)
    is_entry_file = matches_entry_path or path.name.lower() in _TS_ENTRY_NAMES
    pub_scope = is_library or matches_entry_path
    has_routes = bool(_TS_ROUTE_PATTERNS.search(cleaned))
    top_masked = list(cleaned)
    for pattern, kind in (
        (_TS_FUNC_RE, KIND_FUNCTION),
        (_TS_CLASS_RE, KIND_CLASS),
        (_TS_CONST_FN_RE, KIND_FUNCTION),
    ):
        meta = (path, rel, kind, pub_scope, is_entry_file, has_routes)
        for m in pattern.finditer(cleaned):
            _record_ts_decl(m, cleaned, top_masked, meta, out)
    top_text = "".join(top_masked)
    if not pub_scope:
        top_text = _TS_LOCAL_EXPORT_LIST_RE.sub("", top_text)
    out.prod_top_tokens[rel] = set(IDENT_RE.findall(top_text))


def _find_block_spans(
    cleaned: str, pattern: re.Pattern, *, brace_from_end: bool
) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for m in pattern.finditer(cleaned):
        if brace_from_end:
            brace = m.end() - 1
        else:
            brace = cleaned.find("{", m.end())
            semi = cleaned.find(";", m.end())
            if brace < 0 or (0 <= semi < brace):
                continue
        if brace >= 0:
            spans.append((m.start(), brace_block_end(cleaned, brace)))
    return spans


def _in_spans(offset: int, spans: list[tuple[int, int]]) -> bool:
    return any(s <= offset <= e for s, e in spans)


def _rust_item_body(prod_text: str, start_after: int) -> tuple[int, str]:
    brace_pos = prod_text.find("{", start_after)
    semi_pos = prod_text.find(";", start_after)
    if brace_pos >= 0 and (semi_pos < 0 or brace_pos < semi_pos):
        end_pos = brace_block_end(prod_text, brace_pos)
        return end_pos, prod_text[brace_pos : end_pos + 1]
    return (semi_pos if semi_pos >= 0 else start_after), ""


def _record_rust_item(
    match: re.Match,
    prod_text: str,
    top_masked: list[str],
    meta: tuple[Path, str, str, bool, list[tuple[int, int]]],
    out: ExtractedProject,
) -> None:
    path, rel, kind, is_library_crate, trait_spans = meta
    name = match.group("name")
    vis = (match.group("vis") or "").strip()
    end_pos, body = _rust_item_body(prod_text, match.end())
    start_line = line_of_offset(prod_text, match.start())
    end_line = line_of_offset(prod_text, end_pos)
    mask_span(top_masked, match.start(), end_pos)

    in_trait = kind == KIND_FUNCTION and _in_spans(match.start(), trait_spans)
    is_pub_api = (vis == "pub" and is_library_crate) or in_trait
    key = f"rs:{rel}:{name}:{start_line}"
    out.symbols[key] = ProdSymbol(
        key=key,
        name=name,
        simple_name=name,
        kind=kind,
        language=LANG_RUST,
        file=str(path),
        line=start_line,
        end_line=end_line,
        loc=max(1, end_line - start_line + 1),
        is_public_api=is_pub_api,
        is_prod_root=is_pub_api or name == "main",
        is_private=vis.startswith("pub(") or not vis,
        body_tokens=set(IDENT_RE.findall(body)) - {name},
    )


def _rust_test_partition(source: bytes, spans: tuple[tuple[int, int], ...]):
    production = bytearray(source)
    test_tokens = set()
    for start, end in spans:
        region = source[start:end]
        test_tokens.update(IDENT_RE.findall(strip_rust_noise(region.decode("utf-8"))))
        production[start:end] = _NON_NEWLINE_BYTE.sub(b" ", region)
    return strip_rust_noise(production.decode("utf-8")), test_tokens


def extract_rust_file(
    path: Path, root: Path, *, is_library_crate: bool, out: ExtractedProject
) -> None:
    raw = read_text_safe(path)
    if raw is None:
        out.incomplete_languages.add(LANG_RUST)
        return
    if not raw:
        return
    rel = rel_str(path, root)
    if is_test_file(path, root) or any(
        p in {"benches", "examples"} for p in Path(rel).parts[:-1]
    ):
        out.test_file_tokens[rel] = set(IDENT_RE.findall(strip_rust_noise(raw)))
        return
    source = raw.encode("utf-8")
    test_spans = test_byte_ranges(source, path)
    if test_spans is None:
        out.incomplete_languages.add(LANG_RUST)
        return

    out.prod_file_paths.add(rel)
    prod_text, test_tokens = _rust_test_partition(source, test_spans)
    if test_tokens:
        out.test_file_tokens[f"{rel}#cfg(test)"] = test_tokens

    trait_spans = _find_block_spans(
        prod_text, _RUST_TRAIT_IMPL_RE, brace_from_end=False
    )
    top_masked = list(prod_text)
    for pattern, kind in ((_RUST_FN_RE, KIND_FUNCTION), (_RUST_STRUCT_RE, KIND_CLASS)):
        meta = (path, rel, kind, is_library_crate, trait_spans)
        for m in pattern.finditer(prod_text):
            _record_rust_item(m, prod_text, top_masked, meta, out)
    out.prod_top_tokens[rel] = set(IDENT_RE.findall("".join(top_masked)))
