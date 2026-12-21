"""WHATWG file-URL path resolution and specifier rebasing for ``createRequire``."""

from __future__ import annotations

import posixpath
import re
from urllib.parse import quote, unquote

from .url_scope_timing import file_base_dir

_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
_URL_PATHNAME_SAFE = "/:@!$&'()*+,;=-._~%[]|"
_SINGLE_DOT_SEGS = frozenset({".", "%2e"})
_DOUBLE_DOT_SEGS = frozenset({"..", ".%2e", "%2e.", "%2e%2e"})
RawDir = tuple[bool, tuple[str, ...]]


def rebase_relative_specifier(spec: str, base_rel_dir: str | None) -> str:
    """Rebase a relative module specifier from ``base_rel_dir`` to the file's directory."""
    if not base_rel_dir or base_rel_dir == ".":
        return spec
    if not (spec in {".", ".."} or spec.startswith(("./", "../"))):
        return spec
    joined = posixpath.normpath(posixpath.join(base_rel_dir, spec))
    if joined == ".":
        return "."
    if joined == ".." or joined.startswith("../"):
        return joined
    return f"./{joined}"


def clean_url_path(raw: str) -> str:
    return raw.split("?", 1)[0].split("#", 1)[0]


def abs_path_to_rel_dir(core, abs_path: str, *, is_dir: bool = False) -> str | None:
    cleaned = abs_path if is_dir else clean_url_path(abs_path)
    if not cleaned.startswith("/"):
        return None
    target_dir = cleaned if is_dir else posixpath.dirname(cleaned)
    base_dir = file_base_dir(str(core.file_path))
    try:
        return posixpath.relpath(target_dir, base_dir)
    except ValueError:
        return None


def has_encoded_slash(raw: str) -> bool:
    low = raw.lower()
    return "%2f" in low or "%5c" in low


def sanitize_utf16_surrogates(text: str) -> str:
    if not any(0xD800 <= ord(ch) <= 0xDFFF for ch in text):
        return text
    return "".join("\ufffd" if 0xD800 <= ord(ch) <= 0xDFFF else ch for ch in text)


def _step_whatwg_segment(
    stack: list[str], seg: str, *, is_last: bool, is_abs: bool, decode_percent: bool
) -> None:
    low = seg.lower()
    if low in _DOUBLE_DOT_SEGS:
        if stack and (is_abs or stack[-1] != ".."):
            stack.pop()
        elif not is_abs:
            stack.append("..")
    elif low not in _SINGLE_DOT_SEGS:
        stack.append(unquote(seg) if decode_percent else quote(seg, safe=_URL_PATHNAME_SAFE))
        return
    if is_last:
        stack.append("")


def resolve_whatwg_raw(
    parent: RawDir, raw_path: str, *, is_abs: bool, decode_percent: bool
) -> RawDir:
    sanitized = sanitize_utf16_surrogates(raw_path).replace("\\", "/")
    parts = sanitized[1:].split("/") if is_abs else sanitized.split("/")
    eff_abs = is_abs or parent[0]
    stack = [] if is_abs else list(parent[1])
    last_idx = len(parts) - 1
    for idx, seg in enumerate(parts):
        _step_whatwg_segment(
            stack, seg, is_last=(idx == last_idx), is_abs=eff_abs, decode_percent=decode_percent
        )
    return eff_abs, tuple(stack[:-1])


def rel_str_to_raw(rel: str | None) -> RawDir | None:
    if rel is None:
        return None
    if rel == ".":
        return False, ()
    return False, tuple(rel.split("/"))


def raw_dir_to_rel_dir(core, raw_dir: RawDir) -> str | None:
    is_abs, segs = raw_dir
    non_empty = [s for s in segs if s]
    if is_abs:
        return abs_path_to_rel_dir(core, "/" + "/".join(non_empty), is_dir=True)
    return "/".join(non_empty) if non_empty else "."


def decode_file_url_raw_dir(cleaned: str, *, decode_percent: bool = True) -> RawDir | None:
    rest = sanitize_utf16_surrogates(cleaned[len("file://") :]).replace("\\", "/")
    if rest.startswith("localhost/"):
        rest = rest[len("localhost") :]
    if not rest.startswith("/") or (decode_percent and has_encoded_slash(rest)):
        return None
    return resolve_whatwg_raw((True, ()), rest, is_abs=True, decode_percent=decode_percent)


def file_url_or_abs_to_raw_dir(
    core, raw: str, *, decode_percent: bool = True
) -> RawDir | None:
    cleaned = clean_url_path(raw)
    if cleaned.startswith("file://"):
        return decode_file_url_raw_dir(cleaned, decode_percent=decode_percent)
    if cleaned.startswith("/"):
        return rel_str_to_raw(abs_path_to_rel_dir(core, cleaned))
    return None


def resolve_abs_url_raw_spec(
    cleaned: str, *, decode_percent: bool
) -> tuple[bool, RawDir | str | None]:
    if cleaned.startswith("file://"):
        return True, decode_file_url_raw_dir(cleaned, decode_percent=decode_percent)
    if _URL_SCHEME_RE.match(cleaned):
        return True, None
    sanitized = sanitize_utf16_surrogates(cleaned).replace("\\", "/")
    if sanitized.startswith("//"):
        return True, decode_file_url_raw_dir(f"file:{sanitized}", decode_percent=decode_percent)
    if sanitized.startswith("/"):
        return True, resolve_whatwg_raw(
            (True, ()), sanitized, is_abs=True, decode_percent=decode_percent
        )
    return False, sanitized


def url_spec_to_raw_dir(spec: str, *, decode_percent: bool = True) -> RawDir | None:
    cleaned = clean_url_path(spec)
    if not cleaned or (decode_percent and has_encoded_slash(cleaned)):
        return None
    handled, result = resolve_abs_url_raw_spec(cleaned, decode_percent=decode_percent)
    if handled:
        return result if isinstance(result, tuple) else None
    return resolve_whatwg_raw(
        (False, ()),
        result if isinstance(result, str) else "",
        is_abs=False,
        decode_percent=decode_percent,
    )


def dir_from_relative_target(parent_dir: str, rel_target: str) -> str:
    target = rel_target
    if target in {".", ".."} or target.endswith(("/.", "/..")):
        target += "/"
    joined = posixpath.join(parent_dir, target)
    return posixpath.normpath(posixpath.dirname(joined))
