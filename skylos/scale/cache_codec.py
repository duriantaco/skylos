from __future__ import annotations

import ast
import base64
from collections import defaultdict
import dataclasses
import json
from pathlib import Path
import re
from typing import Any
import zlib

from skylos.analysis.ast_cache import MODE_STRICT, load_python_module
from skylos.analysis.file_processing import _ConfigOnlyVisitor
from skylos.analysis.implicit_refs import ImplicitRefTracker
from skylos.config import InlineIgnoreLines, _LoadedConfig
from skylos.rules.quality.clones import Fragment
from skylos.visitors.base import Definition
from skylos.visitors.framework_aware import FrameworkAwareVisitor
from skylos.visitors.test_aware import TestAwareVisitor


_TAG_KEY = "__st__"
_MAX_DECODED_BYTES = 64 * 1024 * 1024
_MISSING = object()
_REF_NODE_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
_LEAF_AST_TYPES = (ast.Name, ast.Constant, ast.Load, ast.Store, ast.Del)

_AST_TYPES: dict[str, type[ast.AST]] = {
    name: obj
    for name, obj in vars(ast).items()
    if isinstance(obj, type) and issubclass(obj, ast.AST)
}

_DD_NAME_TO_FACTORY: dict[str, type] = {
    "list": list,
    "set": set,
    "dict": dict,
    "int": int,
}
_DD_FACTORY_TO_NAME: dict[Any, str] = {
    factory: name for name, factory in _DD_NAME_TO_FACTORY.items()
}

_DICT_OBJECT_TAGS: dict[type, str] = {
    TestAwareVisitor: "tv",
    FrameworkAwareVisitor: "fv",
    ImplicitRefTracker: "irt",
    _ConfigOnlyVisitor: "cv",
}
_TAG_TO_DICT_CLASS: dict[str, type] = {
    tag: cls for cls, tag in _DICT_OBJECT_TAGS.items()
}
_DEFINITION_SLOTS = Definition.__slots__
_DEFINITION_SLOT_SET = frozenset(_DEFINITION_SLOTS)


def _build_definition_defaults() -> tuple[dict[str, Any], dict[str, type]]:
    template = Definition("", "", "", 0)
    scalar_defaults: dict[str, Any] = {}
    container_factories: dict[str, type] = {}
    for slot in _DEFINITION_SLOTS:
        if not hasattr(template, slot):
            continue
        val = getattr(template, slot)
        if type(val) in (list, set, dict):
            container_factories[slot] = type(val)
        else:
            scalar_defaults[slot] = val
    return scalar_defaults, container_factories


_DEF_SCALAR_DEFAULTS, _DEF_CONTAINER_FACTORIES = _build_definition_defaults()


class UnsupportedCacheValue(TypeError):
    """Raised when a value contains a type outside the cache codec allowlist."""


def _is_default_def_slot(slot: str, val: Any) -> bool:
    factory = _DEF_CONTAINER_FACTORIES.get(slot)
    if factory is not None:
        return type(val) is factory and not val
    default = _DEF_SCALAR_DEFAULTS.get(slot, _MISSING)
    if default is _MISSING:
        return False
    return type(val) is type(default) and val == default


def _index_ast_defs(tree: ast.AST) -> dict[tuple[str, int, int], ast.AST]:
    index: dict[tuple[str, int, int], ast.AST] = {}
    stack: list[ast.AST] = [tree]
    while stack:
        node = stack.pop()
        if isinstance(node, _REF_NODE_TYPES):
            index[(type(node).__name__, node.lineno, node.col_offset)] = node
        elif isinstance(node, _LEAF_AST_TYPES):
            continue
        stack.extend(ast.iter_child_nodes(node))
    return index


def _masking_is_active(out: tuple) -> bool:
    cfg = out[11] if len(out) > 11 and isinstance(out[11], dict) else None
    masking = cfg.get("masking") if isinstance(cfg, dict) else None
    if not isinstance(masking, dict):
        return False
    return bool(
        masking.get("names") or masking.get("decorators") or masking.get("bases")
    )


class _Encoder:
    """Strict allowlist JSON encoder for per-file worker output tuples."""

    def __init__(self, *, use_ast_refs: bool = True) -> None:
        self.use_ast_refs = use_ast_refs

    def encode(self, obj: Any) -> Any:
        obj_type = type(obj)
        if obj_type in (str, int, float, bool) or obj is None:
            return obj
        if obj_type is list:
            return [self.encode(x) for x in obj]
        if isinstance(obj, dict):
            return self._encode_dict_mapping(obj)
        return self._encode_non_scalar(obj)

    def _encode_pairs(self, obj: dict[Any, Any]) -> list[list[Any]]:
        return [[self.encode(k), self.encode(v)] for k, v in obj.items()]

    def _encode_defaultdict(self, obj: defaultdict) -> dict[str, Any]:
        factory_name = _DD_FACTORY_TO_NAME.get(obj.default_factory)
        if factory_name is None:
            raise UnsupportedCacheValue(f"defaultdict({obj.default_factory!r})")
        return {_TAG_KEY: "dd", "f": factory_name, "v": self._encode_pairs(obj)}

    def _encode_dict_mapping(self, obj: dict[Any, Any]) -> Any:
        if isinstance(obj, _LoadedConfig):
            return {
                _TAG_KEY: "cfg",
                "v": self._encode_pairs(obj),
                "l": bool(obj.dependency_baseline_locked),
                "g": self.encode(obj.synced_gate),
                "u": bool(obj.unused_synced_gate),
            }
        if isinstance(obj, defaultdict):
            return self._encode_defaultdict(obj)
        if _TAG_KEY not in obj and all(type(k) is str for k in obj):
            return {k: self.encode(v) for k, v in obj.items()}
        return {_TAG_KEY: "d", "v": self._encode_pairs(obj)}

    def _encode_ast(self, node: ast.AST) -> dict[str, Any]:
        cls_name = type(node).__name__
        if cls_name not in _AST_TYPES:
            raise UnsupportedCacheValue(cls_name)
        if (
            self.use_ast_refs
            and isinstance(node, _REF_NODE_TYPES)
            and type(getattr(node, "lineno", None)) is int
            and type(getattr(node, "col_offset", None)) is int
        ):
            return {_TAG_KEY: "ref", "c": cls_name, "l": node.lineno, "o": node.col_offset}
        fields = {
            field_name: self.encode(getattr(node, field_name))
            for field_name in node._fields
            if hasattr(node, field_name)
        }
        attrs = {
            attr_name: getattr(node, attr_name)
            for attr_name in node._attributes
            if hasattr(node, attr_name)
        }
        return {_TAG_KEY: "ast", "c": cls_name, "f": fields, "a": attrs}

    def _encode_definition(self, defn: Definition) -> dict[str, Any]:
        slots: dict[str, Any] = {}
        for slot in _DEFINITION_SLOTS:
            if not hasattr(defn, slot):
                continue
            val = getattr(defn, slot)
            if not _is_default_def_slot(slot, val):
                slots[slot] = self.encode(val)
        return {_TAG_KEY: "def", "v": slots}

    def _encode_non_scalar(self, obj: Any) -> Any:
        obj_type = type(obj)
        handler = _EXACT_ENCODER_HANDLERS.get(obj_type)
        if handler is not None:
            return handler(self, obj)
        if obj_type in _DICT_OBJECT_TAGS:
            tag = _DICT_OBJECT_TAGS[obj_type]
            return {
                _TAG_KEY: tag,
                "v": {k: self.encode(v) for k, v in obj.__dict__.items()},
            }
        if isinstance(obj, Path):
            return {_TAG_KEY: "p", "v": str(obj)}
        if isinstance(obj, re.Pattern):
            return {_TAG_KEY: "re", "p": obj.pattern, "f": obj.flags}
        if isinstance(obj, ast.AST):
            return self._encode_ast(obj)
        raise UnsupportedCacheValue(f"{obj_type.__module__}.{obj_type.__qualname__}")


_EXACT_ENCODER_HANDLERS: dict[type, Any] = {
    tuple: lambda enc, o: {_TAG_KEY: "t", "v": [enc.encode(x) for x in o]},
    set: lambda enc, o: {_TAG_KEY: "s", "v": [enc.encode(x) for x in o]},
    frozenset: lambda enc, o: {_TAG_KEY: "fs", "v": [enc.encode(x) for x in o]},
    InlineIgnoreLines: lambda enc, o: {
        _TAG_KEY: "ign",
        "v": [enc.encode(x) for x in o],
        "b": [enc.encode(x) for x in o.bare_noqa_lines],
    },
    bytes: lambda _enc, o: {_TAG_KEY: "b", "v": base64.b64encode(o).decode("ascii")},
    complex: lambda _enc, o: {_TAG_KEY: "cx", "r": o.real, "i": o.imag},
    type(Ellipsis): lambda _enc, _o: {_TAG_KEY: "e"},
    Definition: _Encoder._encode_definition,
    Fragment: lambda enc, o: {_TAG_KEY: "frag", "v": enc.encode(dataclasses.asdict(o))},
}


class _Decoder:
    """Strict allowlist JSON decoder for per-file worker output tuples."""

    def __init__(self, file_path: str | Path | None = None) -> None:
        self._file_path = file_path
        self._ast_index: dict[tuple[str, int, int], ast.AST] | None = None

    def _resolve_ref(self, payload: dict[str, Any]) -> ast.AST:
        if self._ast_index is None:
            if self._file_path is None:
                raise ValueError("AST ref requires file_path")
            _src, tree = load_python_module(self._file_path, MODE_STRICT)
            if tree is None:
                raise ValueError("source AST unavailable for cache hydration")
            self._ast_index = _index_ast_defs(tree)
        key = (payload.get("c"), payload.get("l"), payload.get("o"))
        node = self._ast_index.get(key)
        if node is None:
            raise ValueError("stale AST ref in cache")
        return node

    def decode(self, obj: Any) -> Any:
        obj_type = type(obj)
        if obj_type in (str, int, float, bool) or obj is None:
            return obj
        if obj_type is list:
            return [self.decode(x) for x in obj]
        if obj_type is dict:
            tag = obj.get(_TAG_KEY)
            if tag is None:
                return {k: self.decode(v) for k, v in obj.items()}
            return self._decode_tagged(tag, obj)
        raise ValueError("unexpected JSON token")

    def _decode_tagged(self, tag: Any, obj: dict[str, Any]) -> Any:
        handler = _TAG_DECODER_HANDLERS.get(tag) if isinstance(tag, str) else None
        if handler is not None:
            return handler(self, obj)
        cls = _TAG_TO_DICT_CLASS.get(tag) if isinstance(tag, str) else None
        if cls is None:
            raise ValueError(f"unknown cache tag: {tag}")
        raw = obj.get("v")
        if not isinstance(raw, dict):
            raise ValueError("invalid object payload")
        inst = cls.__new__(cls)
        inst.__dict__.update({str(k): self.decode(v) for k, v in raw.items()})
        return inst

    def _decode_defaultdict(self, payload: dict[str, Any]) -> defaultdict:
        factory = _DD_NAME_TO_FACTORY.get(payload.get("f", ""))
        if factory is None:
            raise ValueError("unknown defaultdict factory")
        out = defaultdict(factory)
        for k, v in payload["v"]:
            out[self.decode(k)] = self.decode(v)
        return out

    def _decode_regex(self, payload: dict[str, Any]) -> re.Pattern[str]:
        pattern, flags = payload["p"], payload["f"]
        if not isinstance(pattern, str) or type(flags) is not int:
            raise ValueError("invalid regex payload")
        return re.compile(pattern, flags)

    def _decode_definition(self, payload: dict[str, Any]) -> Definition:
        raw = payload.get("v")
        if not isinstance(raw, dict):
            raise ValueError("invalid Definition payload")
        defn = Definition.__new__(Definition)
        for slot, val in _DEF_SCALAR_DEFAULTS.items():
            setattr(defn, slot, val)
        for slot, factory in _DEF_CONTAINER_FACTORIES.items():
            setattr(defn, slot, factory())
        for key, val in raw.items():
            if key in _DEFINITION_SLOT_SET:
                setattr(defn, key, self.decode(val))
        return defn

    def _decode_ast(self, payload: dict[str, Any]) -> ast.AST:
        cls_name = payload.get("c")
        cls = _AST_TYPES.get(cls_name) if isinstance(cls_name, str) else None
        fields_raw, attrs_raw = payload.get("f"), payload.get("a")
        if cls is None or not isinstance(fields_raw, dict) or not isinstance(attrs_raw, dict):
            raise ValueError("invalid AST payload")
        node = cls.__new__(cls)
        for field_name in cls._fields:
            if field_name in fields_raw:
                setattr(node, field_name, self.decode(fields_raw[field_name]))
        for attr_name in cls._attributes:
            if attr_name in attrs_raw:
                setattr(node, attr_name, attrs_raw[attr_name])
        return node


_TAG_DECODER_HANDLERS: dict[str, Any] = {
    "t": lambda dec, p: tuple(dec.decode(x) for x in p["v"]),
    "s": lambda dec, p: {dec.decode(x) for x in p["v"]},
    "fs": lambda dec, p: frozenset(dec.decode(x) for x in p["v"]),
    "d": lambda dec, p: {dec.decode(k): dec.decode(v) for k, v in p["v"]},
    "dd": _Decoder._decode_defaultdict,
    "ign": lambda dec, p: InlineIgnoreLines(
        (dec.decode(x) for x in p["v"]),
        bare_noqa_lines=(dec.decode(x) for x in p["b"]),
    ),
    "b": lambda _dec, p: base64.b64decode(p["v"].encode("ascii")),
    "e": lambda _dec, _p: Ellipsis,
    "cx": lambda _dec, p: complex(p["r"], p["i"]),
    "p": lambda _dec, p: Path(p["v"]),
    "re": _Decoder._decode_regex,
    "cfg": lambda dec, p: _LoadedConfig(
        {dec.decode(k): dec.decode(v) for k, v in p["v"]},
        dependency_baseline_locked=bool(p["l"]),
        synced_gate=dec.decode(p["g"]),
        unused_synced_gate=bool(p["u"]),
    ),
    "def": _Decoder._decode_definition,
    "frag": lambda dec, p: Fragment(**dec.decode(p["v"])),
    "ast": _Decoder._decode_ast,
    "ref": _Decoder._resolve_ref,
}


def encode_cache_tuple(out: tuple, *, max_compressed_bytes: int) -> bytes | None:
    try:
        encoder = _Encoder(use_ast_refs=not _masking_is_active(out))
        encoded = encoder.encode(out)
        raw = json.dumps(encoded, separators=(",", ":")).encode("utf-8")
        if len(raw) > _MAX_DECODED_BYTES:
            return None
        compressed = zlib.compress(raw, level=1)
    except (UnsupportedCacheValue, TypeError, ValueError, OverflowError):
        return None
    if len(compressed) > max_compressed_bytes:
        return None
    return compressed


def decode_cache_tuple(
    blob: bytes, *, file_path: str | Path | None = None
) -> tuple | None:
    try:
        decompressor = zlib.decompressobj()
        raw = decompressor.decompress(blob, _MAX_DECODED_BYTES + 1)
        if len(raw) > _MAX_DECODED_BYTES or decompressor.unconsumed_tail:
            return None
        parsed = json.loads(raw.decode("utf-8"))
        decoded = _Decoder(file_path=file_path).decode(parsed)
    except (zlib.error, UnicodeDecodeError, ValueError, TypeError, KeyError):
        return None
    return decoded if isinstance(decoded, tuple) else None
