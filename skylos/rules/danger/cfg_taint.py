"""Path-Sensitive Product-Lattice Dataflow Engine over Basic-Block CFGs.

Computes intra-procedural + intra-file bottom-up SCC function summaries over the
product lattice:

    L = L_taint (sink-typed bitmask)
      x L_val   (constant / finite-allowlist propagation)
      x L_type  (scalar / allowlist / normalized-path / sanitizer refinement)

Key properties:
- RPO-prioritized worklist with widening and a bounded step count.
- Constant-condition edge pruning: dead branches remain bottom (unreachable),
  eliminating false positives inside statically unreachable code.
- Sound edge-predicate narrowing: dominating allowlists (``x in ALLOWED``),
  equality to constants, early-exit negated guards (``if x not in ALLOWED:
  raise/return``), ``assert`` guards, ``isinstance(x, (int, float, bool, UUID))``,
  strict regex ``fullmatch`` allowlists, and normalized path containment
  (``resolve().is_relative_to``, ``commonpath``, ``realpath + os.sep``).
- Strictly rejects bypassable blacklists (``".." not in p``, ``";" not in cmd``,
  ``"'" not in q``, bare ``startswith(base)`` without separator or normalization,
  ``.replace("..", "")``).
- Sound across reassignment, loop-carried taint fixpoints, and exception-swallowing
  ``try``/``except`` blocks.
- Cached per module AST with automatic invalidation via ``ast_cache``.
"""

from __future__ import annotations

import ast
import heapq
import os
import re
import string
import threading
from collections import Counter, OrderedDict
from dataclasses import dataclass

from skylos.analysis.ast_cache import in_python_ast_cache_session, register_dependent_clear
from skylos.analysis.cfg import (
    EDGE_EXCEPT,
    EDGE_FALSE,
    EDGE_TRUE,
    FunctionCFG,
    build_function_cfg,
)
from skylos.rules.danger.builtin_bindings import builtin_references
from skylos.rules.danger.cfg_cross_file import (
    active_summary_frame,
    expr_is_proven_plain_text,
    module_summary_key,
    passthrough_args_proven_plain_text,
    resolve_cross_file_constant,
    resolve_cross_file_summary,
)
from skylos.rules.danger.checked_annotations import CHOICE, ITEMS, SCALAR
from skylos.rules.danger.danger_redirect import NATIVE_URL_BUILDERS
from skylos.rules.danger.import_proof import _bound_names, provider_binding_is_stable
from skylos.rules.danger.harmless_namespace_use import module_value_rebinding
from skylos.rules.danger.module_namespace import (
    attribute_write_names,
    has_mock_api_patching,
    module_name_for,
)
from skylos.rules.danger.never_returns import (
    NEVER_RETURNING_BUILTINS,
    NEVER_RETURNING_CALLS,
)
from skylos.rules.danger.project_helpers import whole_project_provider_is_stable
from skylos.rules.danger.taint import (
    REQUEST_PROXY_MODULES,
    XSS_SANITIZERS,
    _CBV_REQUEST_FIELDS,
    _REQUEST_PROXY_QUALIFIED,
    _TORNADO_REQUEST_METHODS,
    _reads_server_defined_request_field,
)
from skylos.rules.danger.project_imports import project_import_context
from skylos.rules.danger.request_reads import (
    request_read_default,
    request_read_key,
    writes_request,
)
from skylos.rules.danger.route_parameter_types import route_parameter_types
from skylos.rules.danger.untrusted_sources import (
    UntrustedSourceIndex,
    converted_request_read,
    is_negotiated_choice,
)
from skylos.rules.danger.value_flow import bound_names

# ---------------------------------------------------------------------------
# Sink-typed taint bitmask (join = bitwise OR)
# ---------------------------------------------------------------------------
TAINT_NONE = 0
TAINT_SQL = 1 << 0
TAINT_CMD = 1 << 1
TAINT_PATH = 1 << 2
TAINT_SSRF = 1 << 3
TAINT_XSS = 1 << 4
TAINT_REDIRECT = 1 << 5
TAINT_DESER = 1 << 6
TAINT_LLM = 1 << 7
TAINT_ALL = 0xFF

# ---------------------------------------------------------------------------
# Value-lattice tags (Bot < Const(v) < Set(vs) < Top)
# ---------------------------------------------------------------------------
VAL_BOT = 0
VAL_CONST = 1
VAL_SET = 2
VAL_TOP = 3
VAL_DICT_CONST = 4
VAL_COLLECTION = 5  # A list, set or tuple of constants; VAL_SET is one value out of several
_CONTAINER_KINDS = frozenset({VAL_DICT_CONST, VAL_COLLECTION})
_MAX_ALLOW_SET = 16

# ---------------------------------------------------------------------------
# Safety / type refinement bitmask (join = bitwise AND)
# ---------------------------------------------------------------------------
SAFE_NONE = 0
SAFE_CONST = 1 << 0
SAFE_SCALAR = 1 << 1
SAFE_ALLOWLIST = 1 << 2
SAFE_PATH_NORM = 1 << 3       # Normalized via resolve()/realpath()/abspath()
SAFE_PATH_CONTAINED = 1 << 4  # Proven contained via CFG guard (is_relative_to / commonpath / realpath+sep)
SAFE_IDENTIFIER = 1 << 5      # Strict [A-Za-z0-9_-]+ / isalnum / isidentifier
SAFE_HTML_ESCAPED = 1 << 6
SAFE_CMD_QUOTED = 1 << 7
SAFE_URL_QUOTED = 1 << 8
SAFE_PATH_SANITIZED = 1 << 9  # Sanitizer call (basename / secure_filename / safe_join)
SAFE_REDIRECT_URL = 1 << 10   # Internal URL (url_for/reverse) or host/scheme check
SAFE_URL_ALLOWLISTED = 1 << 11  # Explicit scheme (http/https) + host/netloc allowlist
SAFE_CONSTANT_COMPOSITION = 1 << 12  # Composed from constant or scalar facts
SAFE_FIXED_CHOICE = 1 << 13  # One of the program's own constants, or built from them
_FIXED = SAFE_CONST | SAFE_FIXED_CHOICE

_SAFE_HTTP_SCHEMES = frozenset({"http", "https"})
_URLPARSE_QUALIFIED = frozenset({"urllib.parse.urlparse", "urllib.parse.urlsplit"})

# Safety flags that constitute a positive proof for a given sink mask.
_CONSTANT_ARGUMENT_SAFE = SAFE_CONST | SAFE_SCALAR | SAFE_CONSTANT_COMPOSITION
_UNIVERSAL_SAFE = _CONSTANT_ARGUMENT_SAFE | SAFE_ALLOWLIST | SAFE_IDENTIFIER

_CHARACTER_CLASSES = {
    f"string.{name}": getattr(string, name)
    for name in (
        "ascii_letters",
        "ascii_lowercase",
        "ascii_uppercase",
        "digits",
        "hexdigits",
        "octdigits",
    )
}

_COPYING_BUILTINS = frozenset({"frozenset", "list", "set", "sorted", "tuple"})
_MAP_BUILTIN = frozenset({"map"})
_TEXT_BUILTIN = frozenset({"str"})
_SCALAR_BUILTINS = frozenset({"int", "float", "bool", "complex", "len", "ord", "id", "hash"})
_SCALAR_TYPE_NAMES = frozenset(
    {
        "int",
        "float",
        "bool",
        "UUID",
        "uuid.UUID",
        "Decimal",
        "decimal.Decimal",
        "IPv4Address",
        "IPv6Address",
        "ipaddress.IPv4Address",
        "ipaddress.IPv6Address",
    }
)
_SCALAR_CONSTRUCTORS = frozenset(
    {
        "int",
        "float",
        "bool",
        "complex",
        "len",
        "ord",
        "UUID",
        "uuid.UUID",
        "Decimal",
        "decimal.Decimal",
        "ipaddress.ip_address",
        "ipaddress.IPv4Address",
        "ipaddress.IPv6Address",
        "datetime.fromisoformat",
        "datetime.date.fromisoformat",
        "datetime.datetime.fromisoformat",
        "date.fromisoformat",
    }
)
_PATH_NORM_CALLS = frozenset(
    {
        "os.path.realpath",
        "os.path.abspath",
        "realpath",
        "abspath",
    }
)
_PATH_SANITIZER_CALLS = frozenset(
    {
        "os.path.basename",
        "werkzeug.utils.secure_filename",
        "werkzeug.secure_filename",
        "secure_filename",
        "werkzeug.utils.safe_join",
        "werkzeug.security.safe_join",
        "flask.helpers.safe_join",
        "safe_join",
    }
)
_CMD_SANITIZER_CALLS = frozenset({"shlex.quote", "shlex.join"})
_XSS_SANITIZER_CALLS = frozenset(XSS_SANITIZERS)
_URL_SANITIZER_CALLS = frozenset({"urllib.parse.quote", "urllib.parse.quote_plus"})

_UNTRUSTED_CALL_SOURCES = frozenset({"input"})
_UNTRUSTED_REQUEST_ROOTS = frozenset({"request"})
_UNTRUSTED_QUALIFIED_SOURCES = frozenset(
    {
        "os.getenv",
        "os.environ.get",
        "os.environ.__getitem__",
        "sys.stdin.read",
        "sys.stdin.readline",
    }
)
_DIGIT_METHODS = frozenset({"isdigit", "isnumeric", "isdecimal"})
_IDENT_METHODS = frozenset({"isalnum", "isidentifier"})

_MAX_BLOCK_VISITS = 6
_MAX_STEPS = 10_000
_MAX_ENGINE_CACHE = 128

# Facts kept beside the variables; ``\0`` keeps them off real names, and
# ``join_env`` keeps them only when every incoming path agrees.
_CHECKED_READS = "\0checked reads"
_CHECKED_READ_PREFIX = "\0read:"
_DICT_SLOT_SEP = "\x01"
_MAX_DICT_SLOTS = 32
_FASTAPI_PARAM_MARKERS = frozenset(
    {"Query", "Path", "Header", "Cookie", "Body", "Form", "File"}
)
_FASTAPI_PARAM_MODULES = frozenset({"fastapi", "fastapi.params"})
_TYPING_ANNOTATED_QUALIFIED = frozenset({"typing.Annotated", "typing_extensions.Annotated"})
_PURE_OBJECT_METHODS = frozenset(
    {
        "get",
        "keys",
        "values",
        "items",
        "copy",
        "count",
        "index",
        "strip",
        "lstrip",
        "rstrip",
        "lower",
        "upper",
        "casefold",
        "startswith",
        "endswith",
        "split",
        "rsplit",
        "join",
        "format",
    }
)

_ENGINE_CACHE_LOCK = threading.RLock()
_ENGINE_CACHE: OrderedDict[int, ModuleCFGTaintEngine] = OrderedDict()


def _clear_engine_cache() -> None:
    with _ENGINE_CACHE_LOCK:
        _ENGINE_CACHE.clear()


def evict_cfg_taint_engine(tree: ast.AST | None) -> None:
    """Release the cached CFG engine for a finished AST tree."""
    if tree is None:
        return
    key = id(tree)
    with _ENGINE_CACHE_LOCK:
        cached = _ENGINE_CACHE.get(key)
        if cached is not None and cached.tree is tree:
            _ENGINE_CACHE.pop(key, None)
            cached._func_results.clear()
            cached._function_cfgs.clear()


register_dependent_clear(_clear_engine_cache)


def cfg_taint_enabled() -> bool:
    """Enabled by default; ``SKYLOS_CFG_TAINT=0`` disables for ablation."""
    return os.environ.get("SKYLOS_CFG_TAINT", "1") != "0"


@dataclass(slots=True, frozen=True)
class VarFact:
    """Element of the product lattice L_taint x L_val x L_type."""

    taint: int = TAINT_NONE
    val_kind: int = VAL_TOP
    val: object = None
    safe_flags: int = SAFE_NONE

    def is_tainted_for(self, sink_mask: int) -> bool:
        return bool(self.taint & sink_mask)

    def is_constant_argument(self) -> bool:
        return bool(self.safe_flags & _CONSTANT_ARGUMENT_SAFE) and not (
            self.safe_flags & (SAFE_ALLOWLIST | SAFE_IDENTIFIER)
        )

    def is_fixed_choice(self) -> bool:
        """The client can only pick one of the program's own constants. A
        checked identifier or a number is safe text but still free choice."""
        return self.taint == TAINT_NONE and bool(self.safe_flags & _FIXED)

    def is_proven_safe_for(self, sink_mask: int) -> bool:
        if self.taint & sink_mask:
            return False
        if self.safe_flags & _UNIVERSAL_SAFE:
            return True
        if sink_mask == TAINT_PATH and (self.safe_flags & SAFE_PATH_CONTAINED):
            return True
        if sink_mask == TAINT_REDIRECT and (
            self.safe_flags & (SAFE_REDIRECT_URL | SAFE_URL_ALLOWLISTED)
        ):
            return True
        if sink_mask == TAINT_SSRF and (self.safe_flags & SAFE_URL_ALLOWLISTED):
            return True
        return False


FACT_CLEAN_UNKNOWN = VarFact(TAINT_NONE, VAL_TOP, None, SAFE_NONE)
FACT_TAINTED_ALL = VarFact(TAINT_ALL, VAL_TOP, None, SAFE_NONE)
FACT_SCALAR_SAFE = VarFact(TAINT_NONE, VAL_TOP, None, SAFE_SCALAR)
FACT_ALLOWLIST_SAFE = VarFact(TAINT_NONE, VAL_TOP, None, SAFE_ALLOWLIST)
FACT_IDENT_SAFE = VarFact(TAINT_NONE, VAL_TOP, None, SAFE_IDENTIFIER)


def _const_fact(value: object) -> VarFact:
    return VarFact(TAINT_NONE, VAL_CONST, value, SAFE_CONST)


def _one_of(values: frozenset) -> VarFact:
    if len(values) <= _MAX_ALLOW_SET:
        return VarFact(TAINT_NONE, VAL_SET, values, SAFE_ALLOWLIST | SAFE_FIXED_CHOICE)
    return VarFact(TAINT_NONE, VAL_TOP, None, SAFE_ALLOWLIST | SAFE_FIXED_CHOICE)


def _equal_to(value: object) -> VarFact:
    # SAFE_ALLOWLIST, not SAFE_CONST: the compared name is still the caller's
    # object and may define its own ``__eq__`` and ``__str__``.
    return VarFact(TAINT_NONE, VAL_CONST, value, SAFE_ALLOWLIST | SAFE_FIXED_CHOICE)


_CHANGING_METHODS = frozenset(
    {
        "append",
        "extend",
        "insert",
        "update",
        "add",
        "setdefault",
        "pop",
        "popitem",
        "remove",
        "clear",
        "discard",
    }
)


def _changed_containers(function: ast.AST) -> set[str]:
    changed = set()
    for node in ast.walk(function):
        if isinstance(node, ast.Subscript) and not isinstance(node.ctx, ast.Load):
            holder = node.value
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in _CHANGING_METHODS
        ):
            holder = node.func.value
        else:
            continue
        if isinstance(holder, ast.Name):
            changed.add(holder.id)
    return changed


def _walrus_names(node: ast.AST) -> list[str]:
    return [
        child.target.id
        for child in ast.walk(node)
        if isinstance(child, ast.NamedExpr) and isinstance(child.target, ast.Name)
    ]


def _combined_universal_safety(facts: tuple[VarFact, ...] | list[VarFact]) -> int:
    fixed = SAFE_FIXED_CHOICE if all(fact.is_fixed_choice() for fact in facts) else 0
    if all(fact.is_constant_argument() for fact in facts):
        return SAFE_CONSTANT_COMPOSITION | fixed
    return SAFE_ALLOWLIST | fixed


def _collection_of(item: VarFact) -> VarFact:
    if item.taint != TAINT_NONE or not item.safe_flags & _UNIVERSAL_SAFE:
        return VarFact(item.taint, VAL_TOP, None, SAFE_NONE)
    flags = _combined_universal_safety((item,))
    return VarFact(TAINT_NONE, VAL_COLLECTION, None, flags)


_ENFORCED_FACTS = {
    SCALAR: FACT_SCALAR_SAFE,
    CHOICE: FACT_ALLOWLIST_SAFE,
    ITEMS: _collection_of(FACT_SCALAR_SAFE),
}


def _item_of(collection: VarFact) -> VarFact | None:
    """One item of a collection whose items are all proven safe, else None."""
    if collection.val_kind != VAL_COLLECTION or collection.taint != TAINT_NONE:
        return None
    if collection.val:
        return _one_of(collection.val)
    if not collection.safe_flags & _UNIVERSAL_SAFE:
        return None
    fixed = SAFE_FIXED_CHOICE if collection.is_fixed_choice() else SAFE_NONE
    return VarFact(TAINT_NONE, VAL_TOP, None, SAFE_ALLOWLIST | fixed)


def _join_containers(a: VarFact, b: VarFact, taint: int, safe_flags: int) -> VarFact:
    # Another name may still change a container, and only a container kind
    # records that. Without one, no safety claim can be kept.
    if a.val_kind != b.val_kind:
        return VarFact(taint, VAL_TOP, None, SAFE_NONE)
    if a.val_kind == VAL_COLLECTION:
        known = a.val is not None and b.val is not None
        merged = a.val | b.val if known else None
        if merged is not None and len(merged) > _MAX_ALLOW_SET:
            merged = None
        return VarFact(taint, VAL_COLLECTION, merged, safe_flags)
    keys, values = a.val[0] | b.val[0], a.val[1] | b.val[1]
    if len(keys) > _MAX_ALLOW_SET or len(values) > _MAX_ALLOW_SET:
        return VarFact(taint, VAL_TOP, None, SAFE_NONE)
    return VarFact(taint, VAL_DICT_CONST, (keys, values), safe_flags)


def join_fact(a: VarFact, b: VarFact) -> VarFact:
    """Least upper bound in L_taint x L_val x L_type."""
    if a == b:
        return a
    taint = a.taint | b.taint
    safe_flags = a.safe_flags & b.safe_flags
    if (
        taint == TAINT_NONE
        and not (safe_flags & _UNIVERSAL_SAFE)
        and (a.safe_flags & _UNIVERSAL_SAFE)
        and (b.safe_flags & _UNIVERSAL_SAFE)
    ):
        safe_flags |= _combined_universal_safety((a, b))

    ak, bk = a.val_kind, b.val_kind
    if ak == VAL_BOT:
        return VarFact(taint, bk, b.val, safe_flags)
    if bk == VAL_BOT:
        return VarFact(taint, ak, a.val, safe_flags)
    if ak in _CONTAINER_KINDS or bk in _CONTAINER_KINDS:
        return _join_containers(a, b, taint, safe_flags)
    if ak == VAL_TOP or bk == VAL_TOP:
        return VarFact(taint, VAL_TOP, None, safe_flags)

    if ak == VAL_CONST and bk == VAL_CONST:
        if type(a.val) is type(b.val) and a.val == b.val:
            return VarFact(taint, VAL_CONST, a.val, safe_flags)
        try:
            return VarFact(taint, VAL_SET, frozenset((a.val, b.val)), safe_flags)
        except TypeError:
            return VarFact(taint, VAL_TOP, None, safe_flags)

    # At least one is VAL_SET
    sa = a.val if ak == VAL_SET else frozenset((a.val,))
    sb = b.val if bk == VAL_SET else frozenset((b.val,))
    try:
        merged = sa | sb
    except TypeError:
        return VarFact(taint, VAL_TOP, None, safe_flags)
    if len(merged) <= _MAX_ALLOW_SET:
        return VarFact(taint, VAL_SET, merged, safe_flags)
    return VarFact(taint, VAL_TOP, None, safe_flags)


def _dict_slot_key(var_name: str, key_val: object) -> str | None:
    if isinstance(key_val, str):
        return f"{var_name}{_DICT_SLOT_SEP}s:{key_val!r}"
    if isinstance(key_val, bytes):
        return f"{var_name}{_DICT_SLOT_SEP}b:{key_val!r}"
    if key_val is None:
        return f"{var_name}{_DICT_SLOT_SEP}n"
    if isinstance(key_val, bool):
        return f"{var_name}{_DICT_SLOT_SEP}i:{int(key_val)}"
    if isinstance(key_val, int):
        return f"{var_name}{_DICT_SLOT_SEP}i:{key_val}"
    if isinstance(key_val, float):
        if key_val.is_integer():
            return f"{var_name}{_DICT_SLOT_SEP}i:{int(key_val)}"
        return f"{var_name}{_DICT_SLOT_SEP}f:{key_val!r}"
    return None


def _composite_root(key: str) -> str | None:
    if key.startswith("\0"):
        return None
    if _DICT_SLOT_SEP in key:
        return key.split(_DICT_SLOT_SEP, 1)[0]
    if "." in key:
        return key.split(".", 1)[0]
    return None


def _missing_composite_fact(key: str, other_env: dict[str, VarFact]) -> VarFact:
    root = _composite_root(key)
    if root is None:
        return FACT_CLEAN_UNKNOWN
    rf = other_env.get(root)
    if rf is None:
        if root in _UNTRUSTED_REQUEST_ROOTS:
            return FACT_TAINTED_ALL
        return FACT_CLEAN_UNKNOWN
    return VarFact(rf.taint, VAL_TOP, None, SAFE_NONE)


def _slot_safe_fact(fact: VarFact) -> VarFact:
    if fact.val_kind in _CONTAINER_KINDS:
        return VarFact(fact.taint, VAL_TOP, None, SAFE_NONE)
    return fact


def _aug_assign_fact(cur: VarFact, rhs: VarFact) -> VarFact:
    taint = cur.taint | rhs.taint
    safe = SAFE_NONE
    if (
        taint == TAINT_NONE
        and (cur.safe_flags & SAFE_SCALAR)
        and (rhs.safe_flags & (SAFE_SCALAR | SAFE_CONST))
    ):
        safe = SAFE_SCALAR
    return VarFact(taint, VAL_TOP, None, safe)


def _invalidate_composite_slots(name: str, env: dict[str, VarFact]) -> None:
    attr_prefix = f"{name}."
    dict_prefix = f"{name}{_DICT_SLOT_SEP}"
    stale = [
        k for k in env if k.startswith(attr_prefix) or k.startswith(dict_prefix)
    ]
    for k in stale:
        env.pop(k, None)


def _has_dict_slots(name: str, env: dict[str, VarFact]) -> bool:
    prefix = f"{name}{_DICT_SLOT_SEP}"
    return any(k.startswith(prefix) for k in env)


def _demote_dict_slots(
    name: str, env: dict[str, VarFact], extra_taint: int = TAINT_NONE
) -> None:
    prefix = f"{name}{_DICT_SLOT_SEP}"
    for k in [key for key in env if key.startswith(prefix)]:
        cur = env[k]
        env[k] = VarFact(cur.taint | extra_taint, VAL_TOP, None, SAFE_NONE)


def _demote_attr_slots(
    name: str, env: dict[str, VarFact], extra_taint: int = TAINT_NONE
) -> None:
    prefix = f"{name}."
    for k in [key for key in env if key.startswith(prefix)]:
        cur = env[k]
        env[k] = VarFact(cur.taint | extra_taint, VAL_TOP, None, SAFE_NONE)


def join_env(a: dict[str, VarFact] | None, b: dict[str, VarFact] | None) -> dict[str, VarFact] | None:
    """Pointwise lattice join of two abstract environments (None = bottom/unreachable)."""
    if a is None:
        return dict(b) if b is not None else None
    if b is None:
        return dict(a)
    keys = a.keys() | b.keys()
    out: dict[str, VarFact] = {}
    for k in keys:
        fa = a.get(k)
        fb = b.get(k)
        if k.startswith("\0"):
            # Path-guard sentinels (\0url:, \0url_scheme:, \0url_host:) must
            # hold on ALL incoming branches to survive a join!
            if fa is None or fb is None:
                continue
            if fa == fb:
                out[k] = fa
            continue
        if fa is None:
            out[k] = join_fact(_missing_composite_fact(k, a), fb)
        elif fb is None:
            out[k] = join_fact(fa, _missing_composite_fact(k, b))
        else:
            out[k] = join_fact(fa, fb)
    return out


def _widen_env(old: dict[str, VarFact], new: dict[str, VarFact]) -> dict[str, VarFact]:
    """Widening operator for loop headers to guarantee rapid convergence."""
    out: dict[str, VarFact] = {}
    for k in old.keys() | new.keys():
        if k.startswith("\0"):
            fo = old.get(k)
            fn = new.get(k)
            if fo is not None and fn is not None and fo == fn:
                out[k] = fo
            continue
        fo = old[k] if k in old else _missing_composite_fact(k, old)
        fn = new[k] if k in new else _missing_composite_fact(k, new)
        if fo == fn:
            out[k] = fo
        else:
            # Drop value constants to TOP while preserving exact taint union
            # and intersection of safety flags.
            out[k] = VarFact(fo.taint | fn.taint, VAL_TOP, None, fo.safe_flags & fn.safe_flags)
    return out


# ---------------------------------------------------------------------------
# Strict allowlist regex checker
# ---------------------------------------------------------------------------
# Matches anchored character-class allowlists like ^[a-zA-Z0-9_-]+$, ^\d{1,10}$,
# or ^[a-zA-Z0-9_]+\.(?:png|jpg|gif)$ without dangerous metacharacters.
_SAFE_CHAR_CLASS_RE = re.compile(
    r"^(?:\^|\\A)?(?:\[(?:-|)(?:a-z|A-Z|0-9|a-f|A-F|0-7|_|\\-|\\w|\\d)+(?:-|)\]|\\d|\\w)"
    r"(?:[*+?]|\{\d+(?:,\d*)?\})?(?:\\\.(?:\([a-zA-Z0-9_|]+\)|[a-zA-Z0-9_]+))?(?:\$|\\Z)?$"
)
_SAFE_CHAR_CLASS_WITH_DOT_RE = re.compile(
    r"^(?:\^|\\A)?(?:\[(?:-|)(?:a-z|A-Z|0-9|a-f|A-F|_|\\-|\.|\\w|\\d)+(?:-|)\])"
    r"(?:[*+?]|\{\d+(?:,\d*)?\})?(?:\$|\\Z)?$"
)
_HEX_UUID_RE = re.compile(
    r"^(?:\^|\\A)?(?:\[0-9a-fA-F\]|\\[0-9a-f\\])\{8\}-(?:\[0-9a-fA-F\]|\\[0-9a-f\\])\{4\}-"
    r"(?:\[0-9a-fA-F\]|\\[0-9a-f\\])\{4\}-(?:\[0-9a-fA-F\]|\\[0-9a-f\\])\{4\}-"
    r"(?:\[0-9a-fA-F\]|\\[0-9a-f\\])\{12\}(?:\$|\\Z)?$"
)


def _classify_allowlist_regex(pattern: str, *, fullmatch: bool) -> int:
    """Return taint bits cleared by matching ``pattern``, or 0 if unsafe.

    Never trusts blacklists, unanchored ``match``/``search``, negated classes
    ``[^...]``, dot wildcards ``.``, whitespace ``\\s``, or metacharacters.
    """
    if not pattern or len(pattern) > 128:
        return 0
    if not fullmatch:
        starts_anchored = pattern.startswith("^") or pattern.startswith(r"\A")
        # In Python, ``$`` matches BEFORE a trailing ``\n``; only ``\Z``
        # anchors strictly to end-of-string for ``re.match``.
        ends_anchored = pattern.endswith(r"\Z")
        if not (starts_anchored and ends_anchored):
            return 0
    if "[^" in pattern or r"\s" in pattern or r"\S" in pattern:
        return 0
    if _SAFE_CHAR_CLASS_RE.match(pattern) or _HEX_UUID_RE.match(pattern):
        return TAINT_ALL
    if _SAFE_CHAR_CLASS_WITH_DOT_RE.match(pattern):
        # Dot inside character class allows "..", so do NOT clear TAINT_PATH.
        return TAINT_ALL & ~TAINT_PATH
    return 0


def _dotted_name(node: ast.AST) -> str | None:
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        parts.reverse()
        return ".".join(parts)
    return None


def _literal_value(node: ast.AST) -> tuple[bool, object]:
    """Return (True, value) if ``node`` is a simple immutable literal."""
    if isinstance(node, ast.Constant):
        v = node.value
        if isinstance(v, (str, bytes, int, float, bool)) or v is None:
            return True, v
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        ok, inner = _literal_value(node.operand)
        if ok and isinstance(inner, (int, float)) and not isinstance(inner, bool):
            return True, -inner
    return False, None


def _literal_collection(node: ast.AST) -> frozenset | None:
    """Extract a finite set of constant elements from a literal set/tuple/list/dict."""
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        vals = []
        for elt in node.elts:
            ok, v = _literal_value(elt)
            if not ok:
                return None
            vals.append(v)
        return frozenset(vals)
    if isinstance(node, ast.Dict):
        vals = []
        for k in node.keys:
            if k is None:
                return None
            ok, v = _literal_value(k)
            if not ok:
                return None
            vals.append(v)
        return frozenset(vals)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in ("frozenset", "set", "tuple")
        and len(node.args) == 1
        and not node.keywords
    ):
        return _literal_collection(node.args[0])
    return None


def _literal_dict_values(node: ast.AST) -> frozenset | None:
    """Extract constant values from a literal dict whose values are all literals."""
    if not isinstance(node, ast.Dict) or not node.keys:
        return None
    vals = []
    for k, v in zip(node.keys, node.values):
        if k is None:
            return None
        ok, lv = _literal_value(v)
        if not ok:
            return None
        vals.append(lv)
    return frozenset(vals)


def _is_separator_suffix_expr(node: ast.AST, env: dict[str, VarFact]) -> bool:
    """True when ``node`` provably ends with a path separator (e.g., ``base + os.sep``)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value.endswith(("/", "\\"))
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        rhs = _dotted_name(node.right)
        if rhs in ("os.sep", "sep", "os.path.sep"):
            return True
        if isinstance(node.right, ast.Constant) and isinstance(node.right.value, str):
            return node.right.value.endswith(("/", "\\"))
    if isinstance(node, ast.JoinedStr) and node.values:
        last = node.values[-1]
        if isinstance(last, ast.Constant) and isinstance(last.value, str):
            return last.value.endswith(("/", "\\"))
        if isinstance(last, ast.FormattedValue):
            rhs = _dotted_name(last.value)
            if rhs in ("os.sep", "sep", "os.path.sep"):
                return True
    if isinstance(node, ast.Name):
        fact = env.get(node.id)
        if fact and fact.val_kind == VAL_CONST and isinstance(fact.val, str):
            return fact.val.endswith(("/", "\\"))
    return False


# ---------------------------------------------------------------------------
# Intra-file function summaries (bottom-up over call-graph SCCs)
# ---------------------------------------------------------------------------
@dataclass(slots=True, frozen=True)
class FuncSummary:
    """Compact summary of a module-level function's return taint & safety."""

    param_names: tuple[str, ...]
    param_ret_masks: tuple[int, ...]  # Taint bits flowing from param i to return
    fresh_ret_mask: int               # Fresh taint bits returned unconditionally
    ret_safe_flags: int               # Safety flags unconditionally true on return
    const_fact: VarFact | None = None  # Non-None when every return is a constant
    pos_param_count: int = 0          # Count of posonly + regular positional params
    returns_passthrough_param: bool = False  # True when a return passes a param value through
    requires_plain_text_args: bool = False  # True when caller args must be proven plain text


class _CFGBudgetExceeded(Exception):
    """A function or a helper it depends on did not reach a fixpoint."""


class _SummaryDepthExceeded(_CFGBudgetExceeded):
    """The active summary chain is recursive or too deep to resolve."""


@dataclass(slots=True)
class FunctionTaintResult:
    """Solved CFG product-lattice state for a single function or module."""

    cfg: FunctionCFG
    block_in: list[dict[str, VarFact] | None]
    engine: ModuleCFGTaintEngine
    func_node: ast.AST
    aborted_budget: bool = False
    _stmt_cursor: tuple[int, int, dict[str, VarFact]] | None = None

    def is_block_reachable(self, block_id: int) -> bool:
        """Treat every valid block as potentially reachable after a budget stop."""
        return 0 <= block_id < len(self.block_in) and (
            self.aborted_budget or self.block_in[block_id] is not None
        )

    def is_node_unreachable(self, node: ast.AST) -> bool:
        """True iff ``node`` lies in a statically unreachable CFG block."""
        bid = self.cfg.block_for_node(node)
        if bid is None:
            return False
        return not self.is_block_reachable(bid)

    def env_before_node(self, node: ast.AST) -> dict[str, VarFact] | None:
        """Return an isolated abstract environment immediately before ``node``."""
        if self.aborted_budget:
            return None
        loc = self.cfg.block_and_stmt_index(node)
        if loc is None:
            return None
        bid, sidx = loc
        state = self.block_in[bid]
        if state is None:
            return None
        if sidx < 0:
            return dict(state)

        block = self.cfg.blocks[bid]
        end = min(sidx, len(block.stmts))
        cursor = self._stmt_cursor
        # A query during replay must start from block entry. The cursor is
        # temporarily borrowed and may be between statements.
        self._stmt_cursor = None
        prev_active = self.engine._active_func
        self.engine._active_func = self.func_node
        try:
            if cursor is not None and cursor[0] == bid and cursor[1] <= end:
                _, start, env = cursor
            else:
                start = 0
                env = dict(state)
                if block.header_node is not None:
                    self.engine._apply_header(block.header_node, env)
            for index in range(start, end):
                self.engine._apply_stmt(block.stmts[index], env)
        except _CFGBudgetExceeded:
            return None
        finally:
            self.engine._active_func = prev_active
        self._stmt_cursor = (bid, end, env)
        return dict(env)

    def expr_fact_at(self, expr: ast.AST, context_node: ast.AST) -> VarFact | None:
        """Evaluate ``expr`` at ``context_node``'s exact flow-sensitive point."""
        env = self.env_before_node(context_node)
        if env is None:
            return None
        prev_active = self.engine._active_func
        self.engine._active_func = self.func_node
        try:
            return self.engine._eval_expr(expr, env)
        except _CFGBudgetExceeded:
            # Queries can request a helper summary lazily, after the caller's solve.
            return None
        finally:
            self.engine._active_func = prev_active

    def expr_is_tainted_for(
        self, expr: ast.AST, context_node: ast.AST, sink_mask: int
    ) -> bool | None:
        """Return the taint status, or None if flow evidence is unavailable."""
        fact = self.expr_fact_at(expr, context_node)
        if fact is None:
            return None
        return fact.is_tainted_for(sink_mask)

    def expr_is_proven_safe_for(
        self, expr: ast.AST, context_node: ast.AST, sink_mask: int
    ) -> bool:
        """True iff ``expr`` is proven safe for ``sink_mask`` at ``context_node``."""
        if self.aborted_budget:
            return False
        fact = self.expr_fact_at(expr, context_node)
        if fact is None:
            return False
        return fact.is_proven_safe_for(sink_mask)


def _ast_contains(root: ast.AST, target: ast.AST) -> bool:
    """Check if ``target`` is syntactically inside ``root`` (shallow scope)."""
    if root is target:
        return True
    stack = [root]
    while stack:
        cur = stack.pop()
        if cur is target:
            return True
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and cur is not root:
            continue
        for child in ast.iter_child_nodes(cur):
            stack.append(child)
    return False


# ---------------------------------------------------------------------------
# Tarjan SCC for intra-file bottom-up function summaries
# ---------------------------------------------------------------------------
def _tarjan_sccs_bottom_up(nodes: list[str], adj: dict[str, set[str]]) -> list[list[str]]:
    """Return SCCs in topological callee-first (reverse dependency) order."""
    index = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    on_stack: set[str] = set()
    stack: list[str] = []
    sccs: list[list[str]] = []

    for start in nodes:
        if start in indices:
            continue
        # Iterative Tarjan to avoid recursion limit on deep call graphs.
        call_stack: list[tuple[str, list[str], int]] = [
            (start, sorted(adj.get(start, ())), 0)
        ]
        indices[start] = lowlink[start] = index
        index += 1
        stack.append(start)
        on_stack.add(start)

        while call_stack:
            v, nbrs, pos = call_stack[-1]
            if pos < len(nbrs):
                call_stack[-1] = (v, nbrs, pos + 1)
                w = nbrs[pos]
                if w not in indices:
                    indices[w] = lowlink[w] = index
                    index += 1
                    stack.append(w)
                    on_stack.add(w)
                    call_stack.append((w, sorted(adj.get(w, ())), 0))
                elif w in on_stack:
                    if indices[w] < lowlink[v]:
                        lowlink[v] = indices[w]
            else:
                call_stack.pop()
                if call_stack:
                    parent = call_stack[-1][0]
                    if lowlink[v] < lowlink[parent]:
                        lowlink[parent] = lowlink[v]
                if lowlink[v] == indices[v]:
                    comp: list[str] = []
                    while True:
                        w = stack.pop()
                        on_stack.remove(w)
                        comp.append(w)
                        if w == v:
                            break
                    sccs.append(comp)
    # Tarjan naturally emits sink SCCs (callees with no outgoing edges) first!
    return sccs


# ---------------------------------------------------------------------------
# Module-level CFG Taint Engine (shared across all taint checkers per AST!)
# ---------------------------------------------------------------------------
class ModuleCFGTaintEngine:
    """Runs product-lattice CFG dataflow + bottom-up summaries once per AST."""

    def __init__(
        self, tree: ast.AST, file_path: str | os.PathLike | None = "", *, project_root=None
    ) -> None:
        self.tree = tree
        self._route_types = route_parameter_types(tree)
        self.file_path = os.fspath(file_path) if file_path else ""
        self.project_root = os.fspath(project_root) if project_root is not None else None
        self._builder_sources = None
        self._url_builder_providers: dict[str, bool] = {}
        self._provider_stability: dict[str, bool] = {}
        self._plain_text_cache: dict[tuple[int, int], bool] = {}
        self._tls = threading.local()

        # Module stability checks (cached once per AST, zero re-parse)
        mod_name = module_name_for(self.file_path) if self.file_path else None
        dynamic_rebind, rebound = module_value_rebinding(tree, mod_name)
        attr_writes, computed_writes = attribute_write_names(tree)
        self._dynamic_rebind: bool = dynamic_rebind
        self._rebound_names: frozenset[str] = frozenset(rebound)
        self._attr_write_names: frozenset[str] = frozenset(attr_writes)
        self._computed_attr_writes: bool = computed_writes
        self._has_mock_patching: bool = has_mock_api_patching(tree)

        # Single-pass module index: imports, constant scalars/collections/dicts/regexes,
        # top-level function definitions, and locally bound names.
        self._imports: dict[str, str] = {}
        self._relative_imports: dict[str, tuple[int, str | None, str]] = {}
        self._const_scalars: dict[str, VarFact] = {}
        self._const_collections: dict[str, frozenset] = {}
        self._const_dict_values: dict[str, frozenset] = {}
        self._const_regexes: dict[str, str] = {}
        self._mutable_const_names: set[str] = set()
        self._module_funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self._summaries: dict[str, FuncSummary | None] = {}
        self._summary_module_key: object = module_summary_key(tree, self.file_path)
        self._cross_file_summaries: dict[tuple[int, str], object] = {}
        self._cross_file_constants: dict[tuple[int, str, str], object] = {}
        self._cross_file_used: bool = False
        self._func_results: dict[int, FunctionTaintResult] = {}
        self._function_cfgs: dict[int, FunctionCFG] = {}
        self._request_writers: dict[int, bool] = {}
        self._func_local_bindings: dict[int, frozenset[str]] = {}
        self._changed_by_inner: dict[int, frozenset[str]] = {}
        self._const_texts: dict[str, str] = {}
        self._module_import_counts: dict[str, int] = {}
        self._stable_builtin_nodes: frozenset[int] = builtin_references(
            tree,
            _SCALAR_BUILTINS
            | NEVER_RETURNING_BUILTINS
            | _COPYING_BUILTINS
            | {"enumerate", "isinstance", "map", "next", "str"},
        )

        self._index_module()

    @property
    def _active_func(self) -> ast.AST | None:
        return getattr(self._tls, "active_func", None)

    @_active_func.setter
    def _active_func(self, value: ast.AST | None) -> None:
        self._tls.active_func = value

    @property
    def _summarizing_depth(self) -> int:
        return getattr(self._tls, "summarizing_depth", 0)

    @_summarizing_depth.setter
    def _summarizing_depth(self, value: int) -> None:
        self._tls.summarizing_depth = value

    @property
    def _summary_saw_plain_text_req(self) -> bool:
        return getattr(self._tls, "summary_saw_plain_text_req", False)

    @_summary_saw_plain_text_req.setter
    def _summary_saw_plain_text_req(self, value: bool) -> None:
        self._tls.summary_saw_plain_text_req = value

    def _index_module(self) -> None:
        body = getattr(self.tree, "body", None)
        if not isinstance(body, list):
            return

        assign_counts: dict[str, int] = {}
        mutated_names: set[str] = set()

        # First quick pass: collect mutations/globals/AugAssign across the whole module.
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.Global, ast.Nonlocal)):
                mutated_names.update(node.names)
            elif isinstance(node, ast.AugAssign):
                if isinstance(node.target, ast.Name):
                    mutated_names.add(node.target.id)
            elif isinstance(node, ast.Subscript) and isinstance(
                node.ctx, (ast.Store, ast.Del)
            ):
                if isinstance(node.value, ast.Name):
                    mutated_names.add(node.value.id)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr in (
                    "append",
                    "extend",
                    "insert",
                    "pop",
                    "popitem",
                    "remove",
                    "clear",
                    "add",
                    "update",
                    "setdefault",
                    "discard",
                ):
                    if isinstance(node.func.value, ast.Name):
                        mutated_names.add(node.func.value.id)

        # Count ALL module-level bindings, descending into top-level control flow
        # (if/try/for/with/match) and tuple unpacking, but NOT into def/class bodies.
        plain_pkg_imports: set[str] = set()
        mod_stack: list[ast.AST] = list(body)
        while mod_stack:
            cur = mod_stack.pop()
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                assign_counts[cur.name] = assign_counts.get(cur.name, 0) + 1
                continue
            if isinstance(cur, ast.Lambda):
                continue
            if isinstance(cur, ast.Import):
                for alias in cur.names:
                    local = alias.asname or alias.name.split(".")[0]
                    # Multiple plain ``import pkg.a`` / ``import pkg.b`` bind the
                    # same root package ``pkg -> pkg`` without conflict.
                    if not alias.asname and local in plain_pkg_imports:
                        continue
                    if not alias.asname:
                        plain_pkg_imports.add(local)
                    assign_counts[local] = assign_counts.get(local, 0) + 1
                continue
            if isinstance(cur, ast.ImportFrom):
                for alias in cur.names:
                    if alias.name == "*":
                        continue
                    local = alias.asname or alias.name
                    assign_counts[local] = assign_counts.get(local, 0) + 1
                continue
            if isinstance(cur, ast.Name) and isinstance(cur.ctx, (ast.Store, ast.Del)):
                assign_counts[cur.id] = assign_counts.get(cur.id, 0) + 1
            elif isinstance(cur, ast.ExceptHandler) and cur.name:
                assign_counts[cur.name] = assign_counts.get(cur.name, 0) + 1
            elif hasattr(ast, "MatchAs") and isinstance(cur, ast.MatchAs) and cur.name:
                assign_counts[cur.name] = assign_counts.get(cur.name, 0) + 1
            elif hasattr(ast, "MatchStar") and isinstance(cur, ast.MatchStar) and cur.name:
                assign_counts[cur.name] = assign_counts.get(cur.name, 0) + 1
            elif hasattr(ast, "MatchMapping") and isinstance(cur, ast.MatchMapping) and cur.rest:
                assign_counts[cur.rest] = assign_counts.get(cur.rest, 0) + 1
            for child in ast.iter_child_nodes(cur):
                mod_stack.append(child)

        for stmt in body:
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    local = alias.asname or alias.name.split(".")[0]
                    self._imports[local] = alias.name if alias.asname else local
                    self._module_import_counts[local] = (
                        self._module_import_counts.get(local, 0) + 1
                    )
            elif isinstance(stmt, ast.ImportFrom):
                for alias in stmt.names:
                    if alias.name == "*":
                        continue
                    local = alias.asname or alias.name
                    if stmt.level:
                        self._relative_imports[local] = (
                            stmt.level,
                            stmt.module,
                            alias.name,
                        )
                    elif stmt.module:
                        self._imports[local] = f"{stmt.module}.{alias.name}"
                    self._module_import_counts[local] = (
                        self._module_import_counts.get(local, 0) + 1
                    )

        # Remove ambiguous/rebound module imports (e.g. overwritten, conditionally
        # rebound in ``if``/``try``, or imported twice).
        for local in list(self._imports):
            if (
                assign_counts.get(local, 0) != 1
                or local in self._rebound_names
                or local in mutated_names
            ):
                self._imports.pop(local, None)
        for local in list(self._relative_imports):
            if (
                assign_counts.get(local, 0) != 1
                or local in self._rebound_names
                or local in mutated_names
            ):
                self._relative_imports.pop(local, None)

        if self._dynamic_rebind:
            return

        # Second pass over top-level statements: capture immutable constants & helpers.
        binding_counts = None
        for stmt in body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if (
                    assign_counts.get(stmt.name) == 1
                    and stmt.name not in self._rebound_names
                    and stmt.name not in mutated_names
                    and not stmt.decorator_list
                ):
                    self._module_funcs[stmt.name] = stmt
                continue

            targets: list[ast.Name] = []
            value: ast.AST | None = None
            if isinstance(stmt, ast.Assign):
                targets = [t for t in stmt.targets if isinstance(t, ast.Name)]
                value = stmt.value
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                targets = [stmt.target]
                value = stmt.value
            if not targets or value is None:
                continue
            if binding_counts is None:
                # Hoisted facts can reach nested scopes as well. A parameter,
                # import or conditional write can give a read another binding.
                binding_counts = Counter(
                    name for name, _, _ in _bound_names(self.tree)
                    if name in assign_counts
                )

            for tgt in targets:
                name = tgt.id
                if (
                    binding_counts[name] != 1
                    or name in mutated_names
                    or name in self._rebound_names
                ):
                    continue
                ok, lit = _literal_value(value)
                if ok:
                    self._const_scalars[name] = _const_fact(lit)
                    continue
                text = self._known_characters(value)
                if text is not None:
                    self._const_texts[name] = text
                    continue
                coll = self._literal_collection_checked(value)
                if coll is not None:
                    self._const_collections[name] = coll
                    if isinstance(value, (ast.Set, ast.List, ast.Dict)) or (
                        isinstance(value, ast.Call)
                        and isinstance(value.func, ast.Name)
                        and value.func.id == "set"
                    ):
                        self._mutable_const_names.add(name)
                    dvals = _literal_dict_values(value)
                    if dvals is not None:
                        self._const_dict_values[name] = dvals
                        self._mutable_const_names.add(name)
                    continue
                # Compiled regex constant: SLUG_RE = re.compile(r"^[a-z0-9_-]+$")
                if isinstance(value, ast.Call):
                    raw_re = _dotted_name(value.func)
                    qn = self._resolve_call_name(value)
                    if (
                        qn == "re.compile"
                        and raw_re
                        and raw_re.split(".")[0] in self._imports
                        and not self._is_shadowed_stdlib("re")
                        and self._sanitizer_is_stable(qn, raw_re)
                        and value.args
                        and not isinstance(value.args[0], ast.Starred)
                    ):
                        ok_r, pat = _literal_value(value.args[0])
                        if (
                            ok_r
                            and isinstance(pat, str)
                            and self._regex_flags_are_safe(value, pattern_pos=0)
                        ):
                            self._const_regexes[name] = pat

    def _is_safe_regex_flag_expr(self, expr: ast.AST) -> bool:
        """Allowlist ONLY non-multiline regex flags (ASCII / IGNORECASE)."""
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
            return self._is_safe_regex_flag_expr(
                expr.left
            ) and self._is_safe_regex_flag_expr(expr.right)
        dotted = _dotted_name(expr)
        if not dotted:
            return False
        parts = dotted.split(".")
        root = parts[0]
        mapped = self._imports.get(root)
        if mapped is None:
            return False
        full = f"{mapped}.{'.'.join(parts[1:])}" if len(parts) > 1 else mapped
        return full in ("re.ASCII", "re.A", "re.IGNORECASE", "re.I")

    def _regex_flags_are_safe(
        self, call: ast.Call, *, pattern_pos: int = 0
    ) -> bool:
        """Return True iff ``call`` passes no flags or only allowlisted safe flags."""
        extra_args = call.args[pattern_pos + 1 :]
        if len(extra_args) > 1:
            return False
        for arg in extra_args:
            if isinstance(arg, ast.Starred) or not self._is_safe_regex_flag_expr(arg):
                return False
        for kw in call.keywords:
            if kw.arg != "flags":
                return False
            if not self._is_safe_regex_flag_expr(kw.value):
                return False
        return True

    def _builtin_node_is_stable(self, func_node: ast.AST) -> bool:
        return id(func_node) in self._stable_builtin_nodes

    def _known_characters(
        self, node: ast.AST, env: dict[str, VarFact] | None = None
    ) -> str | None:
        """The text in ``string.ascii_letters + "-_"``, also inside ``set()``."""
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self._known_characters(node.left, env)
            right = self._known_characters(node.right, env)
            return None if left is None or right is None else left + right
        if isinstance(node, ast.Call):
            if self._is_set_call(node):
                return self._known_characters(node.args[0], env)
            return None
        return self._named_characters(_dotted_name(node), env)

    def _is_set_call(self, call: ast.Call) -> bool:
        return (
            isinstance(call.func, ast.Name)
            and call.func.id in {"set", "frozenset"}
            and len(call.args) == 1
            and not call.keywords
            and self._builtin_node_is_stable(call.func)
        )

    def _named_characters(
        self, dotted: str | None, env: dict[str, VarFact] | None
    ) -> str | None:
        if dotted is None:
            return None
        root, _, rest = dotted.partition(".")
        if root in self._local_bindings_for(self._active_func):
            fact = env.get(dotted) if env is not None else None
        else:
            fact = self._const_scalars.get(dotted)
        if fact is not None:
            return fact.val if isinstance(fact.val, str) else None
        if root in self._local_bindings_for(self._active_func):
            return None
        if dotted in self._const_texts:
            return self._const_texts[dotted]
        mapped = self._imports.get(root)
        if mapped is None or self._is_shadowed_stdlib("string"):
            return None
        return _CHARACTER_CLASSES.get(f"{mapped}.{rest}" if rest else mapped)

    def _literal_collection_checked(self, node: ast.AST) -> frozenset | None:
        """Extract literal collection, requiring built-in stability for call forms."""
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in ("frozenset", "set", "tuple")
        ):
            if not self._builtin_node_is_stable(node.func):
                return None
            if len(node.args) != 1 or node.keywords:
                return None
            return self._literal_collection_checked(node.args[0])
        return _literal_collection(node)

    def _local_bindings_for(self, func: ast.AST | None) -> frozenset[str]:
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return frozenset()
        key = id(func)
        cached = self._func_local_bindings.get(key)
        if cached is not None:
            return cached
        bound: set[str] = set(_function_param_names(func))
        stack: list[ast.AST] = list(func.body)
        while stack:
            cur = stack.pop()
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                bound.add(cur.name)
                continue
            if isinstance(cur, ast.Name) and isinstance(cur.ctx, (ast.Store, ast.Del)):
                bound.add(cur.id)
            elif isinstance(cur, ast.Import):
                for alias in cur.names:
                    bound.add(alias.asname or alias.name.split(".")[0])
            elif isinstance(cur, ast.ImportFrom):
                for alias in cur.names:
                    if alias.name == "*":
                        bound.add("*")
                    else:
                        bound.add(alias.asname or alias.name)
            elif isinstance(cur, ast.ExceptHandler) and cur.name:
                bound.add(cur.name)
            for child in ast.iter_child_nodes(cur):
                stack.append(child)
        res = frozenset(bound)
        self._func_local_bindings[key] = res
        return res

    def _is_shadowed_stdlib(self, mod_name: str) -> bool:
        dirs: list[str] = []
        if self.file_path:
            parent = os.path.dirname(self.file_path)
            if parent:
                dirs.append(parent)
        if self.project_root:
            dirs.append(self.project_root)
            src_dir = os.path.join(self.project_root, "src")
            if os.path.isdir(src_dir):
                dirs.append(src_dir)
        for directory in dirs:
            if os.path.isfile(os.path.join(directory, f"{mod_name}.py")) or os.path.isdir(
                os.path.join(directory, mod_name)
            ):
                return True
        return False

    def _resolve_call_name(self, call: ast.Call) -> str | None:
        dotted = _dotted_name(call.func)
        if not dotted:
            return None
        parts = dotted.split(".")
        root = parts[0]
        local_bindings = self._local_bindings_for(self._active_func)
        if root in local_bindings or "*" in local_bindings:
            return dotted
        mapped = self._imports.get(root)
        if mapped is not None:
            if len(parts) == 1:
                return mapped
            return f"{mapped}.{'.'.join(parts[1:])}"
        return dotted

    def _sanitizer_is_stable(self, resolved: str, raw_dotted: str) -> bool:
        if (
            self._dynamic_rebind
            or self._computed_attr_writes
            or self._has_mock_patching
        ):
            return False
        root = raw_dotted.split(".")[0]
        local_bindings = self._local_bindings_for(self._active_func)
        if root in local_bindings or "*" in local_bindings:
            return False
        if any(p in self._rebound_names for p in raw_dotted.split(".")):
            return False
        leaf = resolved.rsplit(".", 1)[-1]
        if leaf in self._attr_write_names:
            return False
        return True

    def _provider_is_stable(self, resolved: str) -> bool:
        """Verify an imported stdlib/library provider is unshadowed and unpatched."""
        mod_root = resolved.split(".", 1)[0]
        if mod_root and self._is_shadowed_stdlib(mod_root):
            return False
        if not self.file_path or not self.project_root:
            return True
        cached = self._provider_stability.get(resolved)
        if cached is not None:
            return cached
        stable = provider_binding_is_stable(
            resolved, self.tree, self.file_path, self.project_root
        )
        if stable:
            ctx = project_import_context(self.tree, self.file_path, self.project_root)
            if ctx is None or not whole_project_provider_is_stable(ctx, resolved):
                stable = False
        self._provider_stability[resolved] = stable
        return stable

    def _native_url_builder(self, resolved: str, raw_dotted: str) -> bool:
        if resolved not in NATIVE_URL_BUILDERS:
            return False
        if self._builder_sources is None:
            self._builder_sources = UntrustedSourceIndex(self.tree)
        if self._builder_sources.resolved_import(self._active_func, raw_dotted) != resolved:
            return False
        # The provenance of an import is shared by calls throughout this module.
        if resolved not in self._url_builder_providers:
            self._url_builder_providers[resolved] = provider_binding_is_stable(
                resolved, self.tree, self.file_path, self.project_root
            )
        return self._url_builder_providers[resolved]

    def _get_summary(self, fname: str) -> FuncSummary | None:
        """Lazily compute bottom-up FuncSummary on demand with depth & cycle guard."""
        if self._dynamic_rebind or fname not in self._module_funcs:
            return None
        if fname in self._summaries:
            summary = self._summaries[fname]
            if summary is None:
                raise _CFGBudgetExceeded
            return summary
        try:
            with active_summary_frame(
                self._summary_module_key, fname, _SummaryDepthExceeded
            ):
                fnode = self._module_funcs[fname]
                self._summarizing_depth += 1
                try:
                    summary = self._summarize_function(fnode)
                finally:
                    self._summarizing_depth -= 1
                self._summaries[fname] = summary
                return summary
        except _CFGBudgetExceeded as error:
            # The step limit applies to the function. The depth limit depends
            # on the caller, so a shallower query must still be able to retry.
            if not isinstance(error, _SummaryDepthExceeded):
                self._summaries[fname] = None
            raise

    def _expr_is_freshly_constructed(
        self,
        expr: ast.AST | None,
        fnode: ast.FunctionDef | ast.AsyncFunctionDef,
        seen_names: set[str] | None = None,
    ) -> bool:
        """True iff ``expr`` produces a freshly constructed literal/builtin/path
        value rather than passing through a caller-supplied parameter object."""
        if expr is None:
            return True
        ok, _ = _literal_value(expr)
        if ok:
            return True
        if isinstance(expr, ast.IfExp):
            return self._expr_is_freshly_constructed(
                expr.body, fnode, seen_names
            ) and self._expr_is_freshly_constructed(expr.orelse, fnode, seen_names)
        if isinstance(expr, ast.Call):
            raw_dotted = _dotted_name(expr.func)
            resolved = self._resolve_call_name(expr)
            if isinstance(expr.func, ast.Name) and expr.func.id in _SCALAR_BUILTINS:
                return self._builtin_node_is_stable(expr.func)
            if (
                resolved in _SCALAR_CONSTRUCTORS
                and raw_dotted
                and raw_dotted.split(".")[0] in self._imports
                and self._sanitizer_is_stable(resolved, raw_dotted)
            ):
                return True
            if resolved in (
                _PATH_SANITIZER_CALLS
                | _URL_SANITIZER_CALLS
                | _PATH_NORM_CALLS
                | NATIVE_URL_BUILDERS
            ) and self._provider_is_stable(resolved):
                return True
            if (
                isinstance(expr.func, ast.Attribute)
                and expr.func.attr == "resolve"
                and not isinstance(expr.func.value, ast.Name)
            ):
                return True
            if isinstance(expr.func, ast.Attribute) and expr.func.attr == "get":
                dict_ref = _dotted_name(expr.func.value)
                if dict_ref and self._resolve_const_dict_values(dict_ref) is not None:
                    if len(expr.args) >= 2:
                        return self._expr_is_freshly_constructed(
                            expr.args[1], fnode, seen_names
                        )
                    for kw in expr.keywords:
                        if kw.arg == "default":
                            return self._expr_is_freshly_constructed(
                                kw.value, fnode, seen_names
                            )
                    return True
            return False
        if isinstance(expr, ast.Subscript):
            dict_ref = _dotted_name(expr.value)
            if dict_ref and self._resolve_const_dict_values(dict_ref) is not None:
                return True
            return False
        if isinstance(expr, ast.Name):
            param_set = set(_function_param_spec(fnode, keep_self=True)[0])
            if expr.id in param_set:
                return False
            if seen_names is None:
                seen_names = set()
            if expr.id in seen_names:
                return False
            seen_names.add(expr.id)
            # Check EVERY binding to ``expr.id`` in ``fnode``; reject any
            # non-simple binding (unpacking, walrus, for, with, match, global/nonlocal).
            assigns: list[ast.AST] = []
            simple_target_ids: set[int] = set()
            stack: list[ast.AST] = list(fnode.body)
            while stack:
                cur = stack.pop()
                if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if cur.name == expr.id:
                        return False
                    for nested in ast.walk(cur):
                        if isinstance(nested, ast.Nonlocal) and expr.id in nested.names:
                            return False
                    continue
                if isinstance(cur, ast.ClassDef):
                    if cur.name == expr.id:
                        return False
                    continue
                if isinstance(cur, (ast.Global, ast.Nonlocal)):
                    if expr.id in cur.names:
                        return False
                elif isinstance(cur, ast.Assign):
                    for tgt in cur.targets:
                        if isinstance(tgt, ast.Name) and tgt.id == expr.id:
                            simple_target_ids.add(id(tgt))
                            assigns.append(cur.value)
                elif isinstance(cur, ast.AnnAssign) and isinstance(cur.target, ast.Name):
                    if cur.target.id == expr.id:
                        if cur.value is None:
                            return False
                        simple_target_ids.add(id(cur.target))
                        assigns.append(cur.value)
                elif isinstance(cur, ast.Name) and isinstance(
                    cur.ctx, (ast.Store, ast.Del)
                ):
                    if cur.id == expr.id and id(cur) not in simple_target_ids:
                        return False
                elif isinstance(cur, ast.ExceptHandler) and cur.name == expr.id:
                    return False
                elif isinstance(cur, (ast.Import, ast.ImportFrom)):
                    for alias in cur.names:
                        if alias.name == "*" or (alias.asname or alias.name.split(".", 1)[0]) == expr.id:
                            return False
                elif hasattr(ast, "MatchAs") and isinstance(cur, ast.MatchAs) and cur.name == expr.id:
                    return False
                elif hasattr(ast, "MatchStar") and isinstance(cur, ast.MatchStar) and cur.name == expr.id:
                    return False
                elif hasattr(ast, "MatchMapping") and isinstance(cur, ast.MatchMapping) and cur.rest == expr.id:
                    return False
                for child in ast.iter_child_nodes(cur):
                    stack.append(child)
            return bool(assigns) and all(
                self._expr_is_freshly_constructed(rhs, fnode, set(seen_names))
                for rhs in assigns
            )
        return False

    def _is_generator_function(
        self, fnode: ast.FunctionDef | ast.AsyncFunctionDef
    ) -> bool:
        """True if ``fnode`` contains ``yield`` or ``yield from`` in its own body."""
        stack: list[ast.AST] = list(fnode.body)
        while stack:
            cur = stack.pop()
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            if isinstance(cur, (ast.Yield, ast.YieldFrom)):
                return True
            for child in ast.iter_child_nodes(cur):
                stack.append(child)
        return False

    def _collect_yield_taint(self, res: FunctionTaintResult) -> int:
        """Conservative union of taint bits yielded anywhere in a generator."""
        taint = TAINT_NONE
        prev_active = self._active_func
        self._active_func = res.func_node
        try:
            for blk in res.cfg.blocks:
                state = res.block_in[blk.id]
                if state is None or blk.is_exit:
                    continue
                env = dict(state)
                if blk.header_node is not None:
                    self._apply_header(blk.header_node, env)
                for stmt in blk.stmts:
                    for node in ast.walk(stmt):
                        if isinstance(node, (ast.Yield, ast.YieldFrom)) and node.value is not None:
                            taint |= self._eval_expr(node.value, env).taint
                    self._apply_stmt(stmt, env)
        finally:
            self._active_func = prev_active
        return taint

    def _function_returns_passthrough_param(
        self, fnode: ast.FunctionDef | ast.AsyncFunctionDef
    ) -> bool:
        """True if any return in ``fnode`` can pass a caller-supplied object through."""
        stack: list[ast.AST] = list(fnode.body)
        while stack:
            cur = stack.pop()
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(cur, ast.Return):
                if not self._expr_is_freshly_constructed(cur.value, fnode):
                    return True
            for child in ast.iter_child_nodes(cur):
                stack.append(child)
        return False

    def _summarize_function(
        self, fnode: ast.FunctionDef | ast.AsyncFunctionDef
    ) -> FuncSummary:
        """Compute compact return-taint & custom-sanitizer summary via CFG."""
        prev_active = self._active_func
        prev_saw_plain = self._summary_saw_plain_text_req
        self._active_func = fnode
        self._summary_saw_plain_text_req = False
        try:
            return self._summarize_function_impl(fnode)
        finally:
            self._active_func = prev_active
            self._summary_saw_plain_text_req = prev_saw_plain

    def _summarize_function_impl(
        self, fnode: ast.FunctionDef | ast.AsyncFunctionDef
    ) -> FuncSummary:
        param_names, pos_param_count = _function_param_spec(fnode, keep_self=True)
        marked_params = self._fastapi_marked_params(fnode)
        inherently_tainted = _UNTRUSTED_REQUEST_ROOTS | marked_params

        # Generator / async-generator functions yield values across iteration;
        # never summarize them as returning ``None`` (``SAFE_CONST``).
        if self._is_generator_function(fnode):
            clean_init = {
                p: (
                    FACT_TAINTED_ALL
                    if p in inherently_tainted
                    else FACT_CLEAN_UNKNOWN
                )
                for p in param_names
            }
            clean_res = self._solve_cfg(fnode, clean_init)
            fresh_yield_taint = self._collect_yield_taint(clean_res)
            return FuncSummary(
                param_names=param_names,
                param_ret_masks=tuple(TAINT_ALL for _ in param_names),
                fresh_ret_mask=fresh_yield_taint,
                ret_safe_flags=SAFE_NONE,
                const_fact=None,
                pos_param_count=pos_param_count,
                returns_passthrough_param=True,
                requires_plain_text_args=self._summary_saw_plain_text_req,
            )
        returns_passthrough = bool(
            param_names and self._function_returns_passthrough_param(fnode)
        )

        # Run 1: all params clean (except request-named / FastAPI-marked params)
        # -> detects fresh untrusted sources & constant returns.
        clean_init = {
            p: (FACT_TAINTED_ALL if p in inherently_tainted else FACT_CLEAN_UNKNOWN)
            for p in param_names
        }
        clean_res = self._solve_cfg(fnode, clean_init)
        ret_facts_clean = self._collect_return_facts(clean_res)

        if not ret_facts_clean:
            return FuncSummary(
                param_names=param_names,
                param_ret_masks=tuple(TAINT_ALL for _ in param_names),
                fresh_ret_mask=TAINT_NONE,
                ret_safe_flags=SAFE_NONE,
                pos_param_count=pos_param_count,
                returns_passthrough_param=returns_passthrough,
                requires_plain_text_args=self._summary_saw_plain_text_req,
            )

        joined_clean = ret_facts_clean[0]
        for rf in ret_facts_clean[1:]:
            joined_clean = join_fact(joined_clean, rf)

        fresh_ret_mask = joined_clean.taint
        const_fact = (
            joined_clean
            if not returns_passthrough
            and joined_clean.taint == TAINT_NONE
            and joined_clean.val_kind in (VAL_CONST, VAL_SET, VAL_COLLECTION)
            else None
        )

        # Run 2 (only if <= 6 params, tiny functions): taint all params at once to
        # check whether function unconditionally sanitizes/coerces its return value!
        if len(param_names) > 6:
            return FuncSummary(
                param_names=param_names,
                param_ret_masks=tuple(TAINT_ALL for _ in param_names),
                fresh_ret_mask=fresh_ret_mask,
                ret_safe_flags=SAFE_NONE,
                const_fact=const_fact,
                pos_param_count=pos_param_count,
                returns_passthrough_param=returns_passthrough,
                requires_plain_text_args=self._summary_saw_plain_text_req,
            )

        all_tainted_init = {p: FACT_TAINTED_ALL for p in param_names}
        tainted_res = self._solve_cfg(fnode, all_tainted_init)
        ret_facts_tainted = self._collect_return_facts(tainted_res)
        if not ret_facts_tainted:
            return FuncSummary(
                param_names=param_names,
                param_ret_masks=tuple(TAINT_ALL for _ in param_names),
                fresh_ret_mask=fresh_ret_mask,
                ret_safe_flags=SAFE_NONE,
                pos_param_count=pos_param_count,
                returns_passthrough_param=returns_passthrough,
                requires_plain_text_args=self._summary_saw_plain_text_req,
            )

        joined_tainted = ret_facts_tainted[0]
        for rf in ret_facts_tainted[1:]:
            joined_tainted = join_fact(joined_tainted, rf)

        saw_plain_req = self._summary_saw_plain_text_req

        # Compute ``returns_passthrough`` from both the AST return expressions
        # and the solved return lattice: if ``joined_tainted`` is a proven true
        # literal constant (``SAFE_CONST``, which is NEVER produced by ``x == c``
        # narrowing) and no plain-text requirement was inherited, the function
        # unconditionally returns an authored constant regardless of its params.
        is_pure_const_return = bool(
            joined_tainted.taint == TAINT_NONE
            and (joined_tainted.safe_flags & SAFE_CONST)
            and not saw_plain_req
        )
        if is_pure_const_return:
            returns_passthrough = False
            if joined_tainted.val_kind in (VAL_CONST, VAL_SET, VAL_COLLECTION):
                const_fact = joined_tainted

        # If even with ALL params tainted, return is clean (e.g., validator or
        # int(x) wrapper or allowlist lookup), every param has 0 taint flow!
        if joined_tainted.taint == TAINT_NONE:
            return FuncSummary(
                param_names=param_names,
                param_ret_masks=tuple(TAINT_NONE for _ in param_names),
                fresh_ret_mask=TAINT_NONE,
                ret_safe_flags=joined_tainted.safe_flags,
                const_fact=const_fact,
                pos_param_count=pos_param_count,
                returns_passthrough_param=returns_passthrough,
                requires_plain_text_args=saw_plain_req,
            )

        # Otherwise, if there are <= 4 params, compute per-param bitmask cleanly
        if len(param_names) <= 4:
            masks: list[int] = []
            for p in param_names:
                p_init = {
                    q: (
                        FACT_TAINTED_ALL
                        if (q == p or q in inherently_tainted)
                        else FACT_CLEAN_UNKNOWN
                    )
                    for q in param_names
                }
                p_res = self._solve_cfg(fnode, p_init)
                p_rets = self._collect_return_facts(p_res)
                if not p_rets:
                    masks.append(TAINT_ALL)
                else:
                    jf = p_rets[0]
                    for rf in p_rets[1:]:
                        jf = join_fact(jf, rf)
                    masks.append(jf.taint)
            return FuncSummary(
                param_names=param_names,
                param_ret_masks=tuple(masks),
                fresh_ret_mask=fresh_ret_mask,
                ret_safe_flags=joined_tainted.safe_flags,
                const_fact=None,
                pos_param_count=pos_param_count,
                returns_passthrough_param=returns_passthrough,
                requires_plain_text_args=saw_plain_req or self._summary_saw_plain_text_req,
            )

        return FuncSummary(
            param_names=param_names,
            param_ret_masks=tuple(joined_tainted.taint for _ in param_names),
            fresh_ret_mask=fresh_ret_mask,
            ret_safe_flags=joined_tainted.safe_flags,
            const_fact=None,
            pos_param_count=pos_param_count,
            returns_passthrough_param=returns_passthrough,
            requires_plain_text_args=saw_plain_req,
        )

    def _collect_return_facts(self, res: FunctionTaintResult) -> list[VarFact]:
        facts: list[VarFact] = []
        exit_id = res.cfg.exit_id
        prev_active = self._active_func
        self._active_func = res.func_node
        try:
            for blk in res.cfg.blocks:
                state = res.block_in[blk.id]
                if state is None or blk.is_exit:
                    continue
                env = dict(state)
                if blk.header_node is not None:
                    self._apply_header(blk.header_node, env)
                returned = False
                raised = False
                for stmt in blk.stmts:
                    if isinstance(stmt, ast.Return):
                        if stmt.value is None:
                            facts.append(_const_fact(None))
                        else:
                            facts.append(self._eval_expr(stmt.value, env))
                        returned = True
                        break
                    if isinstance(stmt, ast.Raise):
                        raised = True
                        break
                    self._apply_stmt(stmt, env)
                # Account for implicit ``return None`` when a reachable block
                # falls off the end of the function directly into ``exit_id``.
                if not returned and not raised:
                    for edge in blk.succs:
                        if edge.dst == exit_id and edge.kind != EDGE_EXCEPT:
                            if edge.condition is not None and edge.kind in (
                                EDGE_TRUE,
                                EDGE_FALSE,
                            ):
                                tv = self._eval_static_truth(edge.condition, env)
                                if (edge.kind == EDGE_TRUE and tv is False) or (
                                    edge.kind == EDGE_FALSE and tv is True
                                ):
                                    continue
                            facts.append(_const_fact(None))
                            break
        finally:
            self._active_func = prev_active
        return facts

    def analyze_function(
        self, func_or_module: ast.AST
    ) -> FunctionTaintResult:
        """Analyze ``func_or_module`` (cached per AST node)."""
        key = id(func_or_module)
        cached = self._func_results.get(key)
        if cached is not None:
            return cached
        init_env: dict[str, VarFact] = dict(self._const_scalars)
        if isinstance(func_or_module, (ast.FunctionDef, ast.AsyncFunctionDef)):
            is_fixture = _has_pytest_fixture_decorator(func_or_module)
            is_test_fn = func_or_module.name.startswith("test_")
            if not is_fixture:
                for p in _function_param_names(func_or_module):
                    if is_test_fn and p in (
                        "tmp_path",
                        "tmpdir",
                        "tmp_path_factory",
                        "tmpdir_factory",
                        "monkeypatch",
                        "capfd",
                        "capsys",
                        "caplog",
                    ):
                        continue
                    init_env[p] = FACT_TAINTED_ALL
                init_env.update(self._enforced_parameters(func_or_module))
        try:
            res = self._solve_cfg(func_or_module, init_env)
        except _CFGBudgetExceeded:
            cfg = self._function_cfg(func_or_module)
            res = FunctionTaintResult(
                cfg=cfg,
                block_in=[None] * len(cfg.blocks),
                engine=self,
                func_node=func_or_module,
                aborted_budget=True,
            )
        self._func_results[key] = res
        return res

    def _enforced_parameters(self, func: ast.AST) -> dict[str, VarFact]:
        kinds = self._route_types.parameters(func)
        return {name: _ENFORCED_FACTS[kind] for name, kind in kinds.items()}

    def _function_cfg(self, node: ast.AST) -> FunctionCFG:
        key = id(node)
        cfg = self._function_cfgs.get(key)
        if cfg is None:
            cfg = build_function_cfg(
                node,
                use_cache=False,
                never_returns=lambda call: self._never_returns(call, node),
            )
            self._function_cfgs[key] = cfg
        return cfg

    def _never_returns(self, call: ast.Call, func: ast.AST) -> bool:
        """``abort(400)`` or ``sys.exit()``: it always raises or exits, so a
        check that ends in it guards the code below as ``raise`` does."""
        raw_dotted = _dotted_name(call.func)
        if not raw_dotted:
            return False
        if raw_dotted in NEVER_RETURNING_BUILTINS:
            return self._builtin_node_is_stable(call.func)
        prev_active = self._active_func
        self._active_func = func
        try:
            resolved = self._resolve_call_name(call)
            return (
                resolved in NEVER_RETURNING_CALLS
                and raw_dotted.split(".")[0] in self._imports
                and self._sanitizer_is_stable(resolved, raw_dotted)
                and self._provider_is_stable(resolved)
            )
        finally:
            self._active_func = prev_active

    def _fastapi_marker_call(self, expr: ast.AST | None) -> bool:
        if not isinstance(expr, ast.Call):
            return False
        raw = _dotted_name(expr.func)
        if not raw or raw.split(".", 1)[0] not in self._imports:
            return False
        resolved = self._resolve_call_name(expr)
        if not resolved:
            return False
        pkg, _, marker = resolved.rpartition(".")
        return marker in _FASTAPI_PARAM_MARKERS and pkg in _FASTAPI_PARAM_MODULES

    def _annotated_has_fastapi_marker(self, ann: ast.AST | None) -> bool:
        if not isinstance(ann, ast.Subscript):
            return False
        ann_name = _dotted_name(ann.value)
        ann_root = ann_name.split(".", 1)[0] if ann_name else ""
        if not ann_name or ann_root not in self._imports:
            return False
        imported = self._imports[ann_root]
        rest = ann_name[len(ann_root) :]
        if f"{imported}{rest}" not in _TYPING_ANNOTATED_QUALIFIED:
            return False
        items = ann.slice.elts if isinstance(ann.slice, ast.Tuple) else [ann.slice]
        return any(self._fastapi_marker_call(meta) for meta in items[1:])

    def _fastapi_marked_params(
        self, fnode: ast.FunctionDef | ast.AsyncFunctionDef
    ) -> frozenset[str]:
        if not self._imports:
            return frozenset()
        positional = [*fnode.args.posonlyargs, *fnode.args.args]
        defaults = list(fnode.args.defaults)
        default_map = dict(
            zip(
                (a.arg for a in positional[len(positional) - len(defaults) :]),
                defaults,
            )
        )
        default_map.update(
            {
                arg.arg: val
                for arg, val in zip(fnode.args.kwonlyargs, fnode.args.kw_defaults)
                if val is not None
            }
        )
        return frozenset(
            arg.arg
            for arg in (*positional, *fnode.args.kwonlyargs)
            if arg.arg not in ("self", "cls")
            and (
                self._fastapi_marker_call(default_map.get(arg.arg))
                or self._annotated_has_fastapi_marker(arg.annotation)
            )
        )

    def analyze_function_inputs(
        self, function: ast.FunctionDef | ast.AsyncFunctionDef, tainted_params: set[str]
    ) -> FunctionTaintResult | None:
        """Analyze a particular call with taint on only its proven inputs."""
        initial = dict(self._const_scalars)
        marked = self._fastapi_marked_params(function)
        initial.update(
            (
                name,
                FACT_TAINTED_ALL
                if (name in tainted_params or name in marked)
                else FACT_CLEAN_UNKNOWN,
            )
            for name in _function_param_names(function)
        )
        try:
            return self._solve_cfg(function, initial)
        except _CFGBudgetExceeded:
            return None

    # -----------------------------------------------------------------------
    # RPO Worklist Fixpoint Solver
    # -----------------------------------------------------------------------
    def _solve_cfg(
        self, func_or_module: ast.AST, init_env: dict[str, VarFact]
    ) -> FunctionTaintResult:
        prev_active = self._active_func
        self._active_func = func_or_module
        try:
            return self._solve_cfg_impl(func_or_module, init_env)
        finally:
            self._active_func = prev_active

    def _solve_cfg_impl(
        self, func_or_module: ast.AST, init_env: dict[str, VarFact]
    ) -> FunctionTaintResult:
        cfg = self._function_cfg(func_or_module)
        n_blocks = len(cfg.blocks)
        block_in: list[dict[str, VarFact] | None] = [None] * n_blocks
        visits = [0] * n_blocks

        block_in[cfg.entry_id] = dict(init_env)
        # Each structurally reachable block has a unique reverse postorder index.
        rpo_idx = cfg.rpo_index
        in_worklist = bytearray(n_blocks)
        worklist = [rpo_idx[cfg.entry_id]]
        in_worklist[cfg.entry_id] = 1
        steps = 0

        while worklist:
            steps += 1
            if steps > _MAX_STEPS:
                raise _CFGBudgetExceeded
            bid = cfg.rpo[heapq.heappop(worklist)]
            in_worklist[bid] = 0

            state_in = block_in[bid]
            if state_in is None:
                continue

            blk = cfg.blocks[bid]
            env = dict(state_in)
            if blk.header_node is not None:
                self._apply_header(blk.header_node, env)
            finished = self._after_last_item(blk.header_node, state_in, env)
            for stmt in blk.stmts:
                self._apply_stmt(stmt, env)

            for condition in {
                id(edge.condition): edge.condition
                for edge in blk.succs
                if edge.condition is not None
            }.values():
                self._bind_condition_names(condition, env)

            # Propagate along outgoing edges with constant pruning & narrowing
            for edge in blk.succs:
                if edge.kind == EDGE_EXCEPT:
                    # EXCEPT edges carry pre-statement state (state_in) joined
                    # with any partial progress before the raising statement!
                    edge_state = join_env(state_in, env)
                elif edge.kind in (EDGE_TRUE, EDGE_FALSE) and edge.condition is not None:
                    branch_is_true = edge.kind == EDGE_TRUE
                    static_val = self._eval_static_truth(edge.condition, env)
                    if static_val is not None and static_val != branch_is_true:
                        # Constant-condition edge pruning: dead branch stays bottom!
                        continue
                    edge_state = self._narrow_state(env, edge.condition, branch_is_true)
                elif edge.kind == EDGE_FALSE and finished is not None:
                    edge_state = finished
                else:
                    edge_state = env

                if edge_state is None:
                    continue

                dst = edge.dst
                old_in = block_in[dst]
                merged = join_env(old_in, edge_state)
                if merged != old_in:
                    visits[dst] += 1
                    if visits[dst] > _MAX_BLOCK_VISITS and old_in is not None:
                        merged = _widen_env(old_in, merged)
                        if merged == old_in:
                            continue
                    block_in[dst] = merged
                    if not in_worklist[dst]:
                        in_worklist[dst] = 1
                        heapq.heappush(worklist, rpo_idx[dst])

        return FunctionTaintResult(
            cfg=cfg,
            block_in=block_in,
            engine=self,
            func_node=func_or_module,
        )

    # -----------------------------------------------------------------------
    # Statement & Header Transfer Functions
    # -----------------------------------------------------------------------
    def _apply_header(self, header: ast.AST, env: dict[str, VarFact]) -> None:
        if isinstance(header, (ast.For, ast.AsyncFor)):
            self._bind_loop_target(header.target, header.iter, env)
        elif isinstance(header, (ast.With, ast.AsyncWith)):
            for item in header.items:
                if item.optional_vars is not None:
                    fact = self._eval_expr(item.context_expr, env)
                    self._bind_target(item.optional_vars, fact, env)
        elif isinstance(header, ast.ExceptHandler):
            if header.name:
                env[header.name] = FACT_CLEAN_UNKNOWN

    @staticmethod
    def _after_last_item(
        header: ast.AST | None, before: dict[str, VarFact], env: dict[str, VarFact]
    ) -> dict[str, VarFact] | None:
        """Where a ``for`` loop ends its variable gets no new item: it keeps
        what the body last made of it."""
        if not isinstance(header, (ast.For, ast.AsyncFor)):
            return None
        finished = dict(env)
        for name in bound_names(header.target):
            if name in before and name in env:
                finished[name] = join_fact(env[name], before[name])
        return finished

    def _element_fact(self, iterable: ast.AST, env: dict[str, VarFact]) -> VarFact:
        fact = self._eval_expr(iterable, env)
        if fact.taint == TAINT_NONE:
            values, is_cross_file = self._resolve_const_collection_with_origin(
                iterable, env
            )
            if values and not is_cross_file:
                return _one_of(values)
        return _item_of(fact) or VarFact(fact.taint, VAL_TOP, None, SAFE_NONE)

    def _assigned_fact(self, value: ast.AST, env: dict[str, VarFact]) -> VarFact:
        """The fact a name gets from ``name = value``.

        Aliasing a mutable local collection/dict (``alias = choices``) allows
        later mutation through the alias (``alias[k] = tainted``), so both names
        lose their claim. A generator reads its input when it is consumed, after
        any change made to that input in between, so it makes no claim either."""
        fact = self._eval_expr(value, env)
        has_slots = isinstance(value, ast.Name) and _has_dict_slots(value.id, env)
        aliased = (
            isinstance(value, ast.Name)
            and value.id in env
            and (env[value.id].val_kind in _CONTAINER_KINDS or has_slots)
        )
        if not aliased and not isinstance(value, ast.GeneratorExp):
            return fact
        unproven = VarFact(fact.taint, VAL_TOP, None, SAFE_NONE)
        if aliased:
            env[value.id] = unproven
            if has_slots:
                _demote_dict_slots(value.id, env, extra_taint=fact.taint)
        return unproven

    def _bind_dict_literal_slots(
        self, name: str, dict_node: ast.Dict, env: dict[str, VarFact]
    ) -> None:
        if (
            name in _UNTRUSTED_REQUEST_ROOTS
            or len(dict_node.keys) > _MAX_DICT_SLOTS
            or self._inner_function_changes(name)
        ):
            return
        for key_node, val_node in zip(dict_node.keys, dict_node.values):
            val_fact = self._eval_expr(val_node, env)
            if key_node is None:
                _demote_dict_slots(name, env, extra_taint=val_fact.taint)
                continue
            ok_k, key_val = _literal_value(key_node)
            slot = _dict_slot_key(name, key_val) if ok_k else None
            if slot is not None:
                env[slot] = _slot_safe_fact(val_fact)
            else:
                _demote_dict_slots(name, env, extra_taint=val_fact.taint)

    def _apply_aug_assign(self, stmt: ast.AugAssign, env: dict[str, VarFact]) -> None:
        rhs = self._eval_expr(stmt.value, env)
        if isinstance(stmt.target, ast.Name):
            cur = env.get(stmt.target.id, FACT_CLEAN_UNKNOWN)
            self._invalidate_url_sentinels(stmt.target.id, env)
            _invalidate_composite_slots(stmt.target.id, env)
            env[stmt.target.id] = _aug_assign_fact(cur, rhs)
        elif isinstance(stmt.target, (ast.Attribute, ast.Subscript)):
            cur = self._eval_expr(stmt.target, env)
            self._bind_target(stmt.target, _aug_assign_fact(cur, rhs), env)

    def _apply_delete_stmt(self, stmt: ast.Delete, env: dict[str, VarFact]) -> None:
        for tgt in stmt.targets:
            if isinstance(tgt, ast.Name):
                self._invalidate_url_sentinels(tgt.id, env)
                _invalidate_composite_slots(tgt.id, env)
                env.pop(tgt.id, None)
            elif isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name):
                env.pop(f"{tgt.value.id}.{tgt.attr}", None)
            elif isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Name):
                ok_k, key_val = _literal_value(tgt.slice)
                slot = _dict_slot_key(tgt.value.id, key_val) if ok_k else None
                if slot is not None:
                    env.pop(slot, None)

    def _apply_assign(
        self, targets: list[ast.AST], value: ast.AST, env: dict[str, VarFact]
    ) -> None:
        val_fact = self._assigned_fact(value, env)
        url_src = self._extract_urlparse_source(value)
        for target in targets:
            self._bind_target(target, val_fact, env)
            if isinstance(target, ast.Name):
                if isinstance(value, ast.Dict):
                    self._bind_dict_literal_slots(target.id, value, env)
                if url_src is not None:
                    env[f"\0url:{target.id}"] = _const_fact(url_src)

    def _apply_stmt(self, stmt: ast.AST, env: dict[str, VarFact]) -> None:
        if isinstance(stmt, ast.Assign):
            self._apply_assign(stmt.targets, stmt.value, env)
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            self._apply_assign([stmt.target], stmt.value, env)
        elif isinstance(stmt, ast.AugAssign):
            self._apply_aug_assign(stmt, env)
        elif isinstance(stmt, ast.Delete):
            self._apply_delete_stmt(stmt, env)
        elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
            names = [alias.asname or alias.name.split(".", 1)[0] for alias in stmt.names]
            if "*" in names:
                names = list(env)
            for name in names:
                self._invalidate_url_sentinels(name, env)
                _invalidate_composite_slots(name, env)
                if name in env:
                    env[name] = join_fact(env[name], FACT_CLEAN_UNKNOWN)
        elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            self._apply_inplace_call(stmt.value, env)
        if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            if isinstance(stmt.value, ast.Call):
                self._apply_receiver_change(stmt.value, env)
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            self._invalidate_url_sentinels(stmt.name, env)
            _invalidate_composite_slots(stmt.name, env)
            env[stmt.name] = FACT_CLEAN_UNKNOWN

    def _invalidate_url_sentinels(self, name: str, env: dict[str, VarFact]) -> None:
        env.pop(f"\0url:{name}", None)
        env.pop(f"\0url_scheme:{name}", None)
        env.pop(f"\0url_host:{name}", None)
        stale = [
            k
            for k, f in env.items()
            if k.startswith("\0url:") and f.val_kind == VAL_CONST and f.val == name
        ]
        for k in stale:
            env.pop(k, None)

    def _extract_urlparse_source(self, expr: ast.AST) -> str | None:
        if not isinstance(expr, ast.Call) or not expr.args:
            return None
        if not isinstance(expr.args[0], ast.Name):
            return None
        raw_dotted = _dotted_name(expr.func)
        resolved = self._resolve_call_name(expr)
        if (
            resolved in _URLPARSE_QUALIFIED
            and raw_dotted
            and raw_dotted.split(".")[0] in self._imports
            and self._sanitizer_is_stable(resolved, raw_dotted)
            and self._provider_is_stable(resolved)
        ):
            return expr.args[0].id
        return None

    def _demote_escaped_containers(self, call: ast.Call, env: dict[str, VarFact]) -> None:
        """Demote local mutable collections/dicts passed to unmodeled calls."""
        if (
            isinstance(call.func, ast.Name)
            and call.func.id
            in ("len", "iter", "tuple", "frozenset", "set", "list", "sorted", "repr", "str", "bool")
            and self._builtin_node_is_stable(call.func)
        ):
            return
        targets = [
            arg.value if isinstance(arg, ast.Starred) else arg for arg in call.args
        ]
        targets.extend(kw.value for kw in call.keywords)
        for target in targets:
            if not isinstance(target, ast.Name):
                continue
            cur = env.get(target.id)
            if cur is not None and cur.val_kind in _CONTAINER_KINDS:
                env[target.id] = VarFact(cur.taint, VAL_TOP, None, SAFE_NONE)
            base_taint = cur.taint if cur is not None else TAINT_NONE
            _demote_dict_slots(target.id, env, extra_taint=base_taint)
            _demote_attr_slots(target.id, env, extra_taint=base_taint)

    def _apply_inplace_call(self, call: ast.Call, env: dict[str, VarFact]) -> None:
        self._demote_escaped_containers(call, env)
        self._apply_receiver_change(call, env)

    def _apply_receiver_change(self, call: ast.Call, env: dict[str, VarFact]) -> None:
        if not isinstance(call.func, ast.Attribute):
            return
        if not isinstance(call.func.value, ast.Name):
            return
        recv = call.func.value.id
        if call.func.attr not in _CHANGING_METHODS:
            if call.func.attr not in _PURE_OBJECT_METHODS:
                base_taint = env.get(recv, FACT_CLEAN_UNKNOWN).taint
                _demote_attr_slots(recv, env, extra_taint=base_taint)
            return
        cur = env.get(recv, FACT_CLEAN_UNKNOWN)
        added = [self._eval_expr(arg, env) for arg in call.args]
        added += [self._eval_expr(kw.value, env) for kw in call.keywords]
        added_taint = cur.taint
        for fact in added:
            added_taint |= fact.taint
        if (
            added_taint != cur.taint
            or cur.val_kind in _CONTAINER_KINDS
            or not all(fact.safe_flags & _UNIVERSAL_SAFE for fact in added)
        ):
            env[recv] = VarFact(added_taint, VAL_TOP, None, SAFE_NONE)
        _demote_dict_slots(recv, env, extra_taint=added_taint)

    def _bind_loop_target(
        self, target: ast.AST, iterable: ast.AST, env: dict[str, VarFact]
    ) -> None:
        """Bind what a loop yields; ``enumerate`` yields a number first."""
        self._bind_target(target, self._element_fact(iterable, env), env)
        if (
            isinstance(target, (ast.Tuple, ast.List))
            and len(target.elts) == 2
            and isinstance(target.elts[0], ast.Name)
            and isinstance(iterable, ast.Call)
            and isinstance(iterable.func, ast.Name)
            and iterable.func.id == "enumerate"
            and self._builtin_node_is_stable(iterable.func)
        ):
            env[target.elts[0].id] = FACT_SCALAR_SAFE

    def _converted_request_value(
        self, call: ast.Call, env: dict[str, VarFact]
    ) -> VarFact | None:
        read = converted_request_read(call)
        if read is None or not self._builtin_node_is_stable(read[0]):
            return None
        if read[1] is None:
            return FACT_SCALAR_SAFE
        return join_fact(FACT_SCALAR_SAFE, self._eval_expr(read[1], env))

    def _inner_function_changes(self, name: str) -> bool:
        """A function defined inside the current one fills the container."""
        outer = self._active_func
        if not isinstance(outer, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return False
        changed = self._changed_by_inner.get(id(outer))
        if changed is None:
            changed = frozenset(
                name
                for inner in ast.walk(outer)
                if inner is not outer
                and isinstance(
                    inner, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
                )
                for name in _changed_containers(inner)
            )
            self._changed_by_inner[id(outer)] = changed
        return name in changed

    def _bind_subscript_target(
        self, target: ast.Subscript, fact: VarFact, env: dict[str, VarFact]
    ) -> None:
        if not isinstance(target.value, ast.Name):
            return
        recv = target.value.id
        cur = env.get(recv, FACT_CLEAN_UNKNOWN)
        env[recv] = VarFact(cur.taint | fact.taint, VAL_TOP, None, SAFE_NONE)
        if recv in _UNTRUSTED_REQUEST_ROOTS or self._inner_function_changes(recv):
            return
        ok_k, key_val = _literal_value(target.slice)
        slot = _dict_slot_key(recv, key_val) if ok_k else None
        if slot is not None:
            env[slot] = _slot_safe_fact(fact)
        else:
            _demote_dict_slots(recv, env, extra_taint=fact.taint)

    def _bind_name_target(
        self, name: str, fact: VarFact, env: dict[str, VarFact]
    ) -> None:
        self._invalidate_url_sentinels(name, env)
        _invalidate_composite_slots(name, env)
        if fact.val_kind in _CONTAINER_KINDS and self._inner_function_changes(name):
            fact = VarFact(fact.taint, VAL_TOP, None, SAFE_NONE)
        env[name] = fact

    def _bind_target(
        self, target: ast.AST, fact: VarFact, env: dict[str, VarFact]
    ) -> None:
        if isinstance(target, ast.Name):
            self._bind_name_target(target.id, fact, env)
        elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
            if target.value.id not in _UNTRUSTED_REQUEST_ROOTS:
                env[f"{target.value.id}.{target.attr}"] = _slot_safe_fact(fact)
        elif isinstance(target, (ast.Tuple, ast.List)):
            elem = VarFact(fact.taint, VAL_TOP, None, fact.safe_flags & ~SAFE_CONST)
            for elt in target.elts:
                inner = elt.value if isinstance(elt, ast.Starred) else elt
                self._bind_target(inner, elem, env)
        elif isinstance(target, ast.Subscript):
            self._bind_subscript_target(target, fact, env)

    def _is_aliased_request_proxy(self, name: str, env: dict[str, VarFact]) -> bool:
        if name in self._local_bindings_for(self._active_func):
            return False
        imported = self._imports.get(name)
        if imported not in _REQUEST_PROXY_QUALIFIED:
            return False
        existing = env.get(name)
        return existing is None or existing.taint != TAINT_NONE

    @staticmethod
    def _chain_root_and_parts(node: ast.AST) -> tuple[str | None, list[str | None]]:
        parts: list[str | None] = []
        current = node
        while isinstance(current, (ast.Attribute, ast.Subscript)):
            parts.append(current.attr if isinstance(current, ast.Attribute) else None)
            current = current.value
        if not isinstance(current, ast.Name):
            return None, []
        parts.reverse()
        return current.id, parts

    def _is_imported_request_proxy(
        self, root: str, parts: list[str | None], node: ast.AST
    ) -> bool:
        if root in self._local_bindings_for(self._active_func):
            return False
        imported = self._imports.get(root)
        is_mod_proxy = (
            imported in REQUEST_PROXY_MODULES and bool(parts) and parts[0] == "request"
        )
        if not (is_mod_proxy or imported in _REQUEST_PROXY_QUALIFIED):
            return False
        return not _reads_server_defined_request_field(node)

    def _is_untrusted_request_expr(
        self, node: ast.AST, env: dict[str, VarFact]
    ) -> bool:
        root, parts = self._chain_root_and_parts(node)
        if root is None:
            return False
        if root == "self":
            return (
                len(parts) >= 2
                and parts[0] == "request"
                and parts[1] in _CBV_REQUEST_FIELDS
            )
        if root in _UNTRUSTED_REQUEST_ROOTS:
            req_fact = env.get(root)
            if req_fact is not None and req_fact.taint == TAINT_NONE:
                return False
            return not _reads_server_defined_request_field(node)
        return self._is_imported_request_proxy(root, parts, node)

    def _eval_inline_dict_key(
        self, dict_node: ast.Dict, key_val: object, env: dict[str, VarFact]
    ) -> VarFact | None:
        target_slot = _dict_slot_key("", key_val)
        if target_slot is None:
            return None
        matched: VarFact | None = None
        for key_node, val_node in zip(dict_node.keys, dict_node.values):
            val_fact = self._eval_expr(val_node, env)
            if key_node is None:
                if matched is not None:
                    matched = VarFact(
                        matched.taint | val_fact.taint, VAL_TOP, None, SAFE_NONE
                    )
                continue
            ok_k, item_key = _literal_value(key_node)
            if ok_k and _dict_slot_key("", item_key) == target_slot:
                matched = val_fact
            elif not ok_k and matched is not None:
                matched = VarFact(
                    matched.taint | val_fact.taint, VAL_TOP, None, SAFE_NONE
                )
        return matched

    def _eval_dict_slot_read(
        self, container: ast.AST, key_node: ast.AST, env: dict[str, VarFact]
    ) -> VarFact | None:
        if isinstance(key_node, ast.Slice):
            return None
        ok_k, key_val = _literal_value(key_node)
        if not ok_k:
            return None
        if isinstance(container, ast.Dict):
            return self._eval_inline_dict_key(container, key_val, env)
        if isinstance(container, ast.Name) and container.id not in _UNTRUSTED_REQUEST_ROOTS:
            slot = _dict_slot_key(container.id, key_val)
            if slot is not None:
                return env.get(slot)
        return None

    def _eval_dict_get_slot(
        self, call: ast.Call, env: dict[str, VarFact]
    ) -> VarFact | None:
        if not call.args:
            return None
        slot_fact = self._eval_dict_slot_read(call.func.value, call.args[0], env)
        if slot_fact is None:
            return None
        if len(call.args) >= 2:
            return join_fact(slot_fact, self._eval_expr(call.args[1], env))
        for kw in call.keywords:
            if kw.arg == "default":
                return join_fact(slot_fact, self._eval_expr(kw.value, env))
        return join_fact(slot_fact, _const_fact(None))

    # -----------------------------------------------------------------------
    # Abstract Expression Evaluation
    # -----------------------------------------------------------------------
    def _eval_expr(self, node: ast.AST | None, env: dict[str, VarFact]) -> VarFact:
        if node is None:
            return FACT_CLEAN_UNKNOWN

        ok, lit = _literal_value(node)
        if ok:
            return _const_fact(lit)

        if isinstance(node, ast.Name):
            fact = env.get(node.id)
            if fact is not None:
                return fact
            if node.id in _UNTRUSTED_REQUEST_ROOTS or self._is_aliased_request_proxy(
                node.id, env
            ):
                return FACT_TAINTED_ALL
            const = self._const_scalars.get(node.id)
            if const is not None:
                return const
            return FACT_CLEAN_UNKNOWN

        if isinstance(node, ast.Starred):
            return VarFact(self._eval_expr(node.value, env).taint, VAL_TOP, None, SAFE_NONE)

        if isinstance(node, ast.Await):
            return self._eval_expr(node.value, env)

        if isinstance(node, ast.NamedExpr):
            fact = self._eval_expr(node.value, env)
            self._bind_target(node.target, fact, env)
            return fact

        if isinstance(node, ast.JoinedStr):
            taint = TAINT_NONE
            all_const = True
            const_parts: list[str] = []
            hole_facts: list[VarFact] = []
            for part in node.values:
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    const_parts.append(part.value)
                elif isinstance(part, ast.FormattedValue):
                    fv = self._eval_expr(part.value, env)
                    hole_facts.append(fv)
                    taint |= fv.taint
                    if part.format_spec is not None:
                        spec_f = self._eval_expr(part.format_spec, env)
                        hole_facts.append(spec_f)
                        taint |= spec_f.taint
                        all_const = False
                    if (
                        fv.val_kind == VAL_CONST
                        and fv.taint == TAINT_NONE
                        and (fv.safe_flags & SAFE_CONST)
                        and part.format_spec is None
                        and part.conversion in (-1, ord("s"))
                    ):
                        const_parts.append(str(fv.val))
                    else:
                        all_const = False
                else:
                    all_const = False
            if all_const and taint == TAINT_NONE:
                return _const_fact("".join(const_parts))
            # If all formatted holes (and format specs) are proven safe
            # scalars/allowlisted/const (taint == 0), result is safe for interpolation!
            safe = SAFE_NONE
            if taint == TAINT_NONE and hole_facts and all(
                fact.safe_flags & _UNIVERSAL_SAFE for fact in hole_facts
            ):
                safe = _combined_universal_safety(hole_facts)
            return VarFact(taint, VAL_TOP, None, safe)

        if isinstance(node, ast.BinOp):
            lf = self._eval_expr(node.left, env)
            rf = self._eval_expr(node.right, env)
            taint = lf.taint | rf.taint
            # Constant folding for +, -, *, / on true literal constants only
            if (
                taint == TAINT_NONE
                and lf.val_kind == VAL_CONST
                and rf.val_kind == VAL_CONST
                and (lf.safe_flags & SAFE_CONST)
                and (rf.safe_flags & SAFE_CONST)
            ):
                folded = _fold_binop(node.op, lf.val, rf.val)
                if folded is not _NO_FOLD:
                    return _const_fact(folded)
            safe = SAFE_NONE
            if isinstance(node.op, ast.Add) and (lf.safe_flags & SAFE_REDIRECT_URL):
                taint &= ~TAINT_REDIRECT
                safe |= SAFE_REDIRECT_URL
            if (
                taint == TAINT_NONE
                and (lf.safe_flags & _UNIVERSAL_SAFE)
                and (rf.safe_flags & _UNIVERSAL_SAFE)
            ):
                safe |= _combined_universal_safety((lf, rf))
            return VarFact(taint, VAL_TOP, None, safe)

        if isinstance(node, ast.UnaryOp):
            of = self._eval_expr(node.operand, env)
            if (
                of.val_kind == VAL_CONST
                and of.taint == TAINT_NONE
                and (of.safe_flags & SAFE_CONST)
            ):
                if isinstance(node.op, ast.Not):
                    return _const_fact(not of.val)
                if isinstance(node.op, ast.USub) and isinstance(of.val, (int, float)):
                    return _const_fact(-of.val)
            if isinstance(node.op, ast.Not):
                return FACT_SCALAR_SAFE
            return VarFact(of.taint, VAL_TOP, None, of.safe_flags & SAFE_SCALAR)

        if isinstance(node, ast.BoolOp):
            return self._eval_bool_op(node, env)

        if isinstance(node, ast.IfExp):
            cond = self._eval_static_truth(node.test, env)
            if cond is True:
                return self._eval_expr(node.body, env)
            if cond is False:
                return self._eval_expr(node.orelse, env)
            t_env = self._narrow_state(env, node.test, True)
            f_env = self._narrow_state(env, node.test, False)
            return join_fact(
                self._eval_expr(node.body, t_env),
                self._eval_expr(node.orelse, f_env),
            )

        if isinstance(node, ast.Compare):
            truth = self._eval_static_truth(node, env)
            if truth is not None:
                return _const_fact(truth)
            return FACT_SCALAR_SAFE

        if isinstance(node, ast.Subscript):
            read_fact = self._checked_request_read(node, env)
            if read_fact is not None:
                return read_fact
            slot_fact = self._eval_dict_slot_read(node.value, node.slice, env)
            if slot_fact is not None:
                return slot_fact
            # Constant dict lookup: SORT_MAP[user_key] or constants.SORT_MAP[user_key] -> SAFE_ALLOWLIST!
            lookup = self._lookup_fact(node.value, env)
            if lookup is not None:
                return lookup
            if self._is_untrusted_request_expr(node, env):
                return FACT_TAINTED_ALL
            vf = self._eval_expr(node.value, env)
            item = None if isinstance(node.slice, ast.Slice) else _item_of(vf)
            if item is not None:
                return item
            sf = self._eval_expr(node.slice, env)
            # Subscripting a tainted container yields tainted value; subscripting
            # an untrusted key into an unknown mutable mapping can also be tainted
            # for path/ssrf/sql lookups unless it's a proven constant dict above.
            return VarFact(vf.taint | sf.taint, VAL_TOP, None, SAFE_NONE)

        if isinstance(node, ast.Attribute):
            if self._is_untrusted_request_expr(node, env):
                return FACT_TAINTED_ALL
            # Path(...).name is always a single filename component (path-safe)
            if node.attr == "name":
                vf = self._eval_expr(node.value, env)
                if _looks_like_path_expr(node.value):
                    return VarFact(
                        vf.taint & ~TAINT_PATH,
                        VAL_TOP,
                        None,
                        SAFE_PATH_CONTAINED,
                    )
            field = self._route_types.field(self._active_func, node)
            if field is not None:
                return _ENFORCED_FACTS[field]
            if isinstance(node.value, ast.Name):
                attr_fact = env.get(f"{node.value.id}.{node.attr}")
                if attr_fact is not None:
                    return attr_fact
            vf = self._eval_expr(node.value, env)
            return VarFact(vf.taint, VAL_TOP, None, SAFE_NONE)

        if isinstance(node, ast.Call):
            return self._eval_call(node, env)

        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            coll = _literal_collection(node)
            if coll is not None:
                return VarFact(
                    TAINT_NONE,
                    VAL_COLLECTION,
                    coll if len(coll) <= _MAX_ALLOW_SET else None,
                    SAFE_CONST,
                )
            taint = TAINT_NONE
            for elt in node.elts:
                taint |= self._eval_expr(elt, env).taint
            return VarFact(taint, VAL_TOP, None, SAFE_NONE)

        if isinstance(node, ast.Dict):
            keys = _literal_collection(node)
            vals = _literal_dict_values(node)
            if (
                keys is not None
                and vals is not None
                and len(keys) <= _MAX_ALLOW_SET
                and len(vals) <= _MAX_ALLOW_SET
            ):
                return VarFact(TAINT_NONE, VAL_DICT_CONST, (keys, vals), SAFE_CONST)
            taint = TAINT_NONE
            for k, v in zip(node.keys, node.values):
                if k is not None:
                    taint |= self._eval_expr(k, env).taint
                taint |= self._eval_expr(v, env).taint
            return VarFact(taint, VAL_TOP, None, SAFE_NONE)

        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            inner = dict(env)
            for gen in node.generators:
                self._bind_loop_target(gen.target, gen.iter, inner)
                for condition in gen.ifs:
                    self._bind_condition_names(condition, inner)
                    self._apply_narrowing(inner, condition, True)
            if isinstance(node, ast.DictComp):
                taint = (
                    self._eval_expr(node.key, inner).taint
                    | self._eval_expr(node.value, inner).taint
                )
            else:
                return _collection_of(self._eval_expr(node.elt, inner))
            return VarFact(taint, VAL_TOP, None, SAFE_NONE)

        return FACT_CLEAN_UNKNOWN

    def _eval_bool_op(self, node: ast.BoolOp, env: dict[str, VarFact]) -> VarFact:
        """Join the operands that can be the result.

        An operand runs only after every earlier one was truthy (``and``) or
        falsy (``or``), so the earlier tests narrow it. ``x and y`` yields
        ``x`` only when ``x`` is falsy, and an empty value carries nothing."""
        is_and = isinstance(node.op, ast.And)
        acc: VarFact | None = None
        all_prev_const = True
        scope = env
        previous = None
        for value in node.values:
            if previous is not None:
                scope = self._narrow_state(scope, previous, is_and)
            fact = self._eval_expr(value, scope)
            self._keep_assigned_names(value, scope, env)
            previous = value
            if fact.val_kind == VAL_CONST and fact.taint == TAINT_NONE:
                acc = fact if acc is None else join_fact(acc, fact)
                if bool(fact.val) != is_and:
                    # No later operand runs after a falsy ``and`` operand or a
                    # truthy ``or`` operand.
                    return _const_fact(fact.val) if all_prev_const else acc
                continue
            all_prev_const = False
            if is_and and value is not node.values[-1]:
                fact = self._falsy_fact(value, fact)
            acc = fact if acc is None else join_fact(acc, fact)
        return acc or FACT_CLEAN_UNKNOWN

    @staticmethod
    def _falsy_fact(value: ast.AST, fact: VarFact) -> VarFact:
        if fact.taint != TAINT_NONE and request_read_key(value) is not None:
            return VarFact(
                TAINT_NONE, VAL_TOP, None, SAFE_ALLOWLIST | SAFE_FIXED_CHOICE
            )
        return VarFact(TAINT_NONE, VAL_TOP, None, fact.safe_flags & _UNIVERSAL_SAFE)

    @staticmethod
    def _keep_assigned_names(
        value: ast.AST, scope: dict[str, VarFact], env: dict[str, VarFact]
    ) -> None:
        """``a and (b := f())`` binds ``b`` for the code after the operand."""
        if scope is env:
            return
        for name in _walrus_names(value):
            if name in scope:
                env[name] = join_fact(env.get(name, FACT_CLEAN_UNKNOWN), scope[name])

    def _bind_condition_names(
        self, condition: ast.AST, env: dict[str, VarFact]
    ) -> None:
        if _walrus_names(condition):
            self._eval_expr(condition, env)

    def _safe_items_call(
        self, call: ast.Call, env: dict[str, VarFact]
    ) -> VarFact | None:
        """``", ".join(map(str, ids))`` and ``sorted(ids)`` hold what the items
        of ``ids`` hold. None when an item is not proven safe."""
        if len(call.args) != 1 or call.keywords or isinstance(call.args[0], ast.Starred):
            return None
        joins = self._joins_with_constant(call.func, env)
        if not joins and not self._is_stable_builtin(call.func, _COPYING_BUILTINS):
            return None
        items = self._iterated_items(call.args[0], env)
        item = _item_of(items) if items is not None else None
        return item if joins or item is None else _collection_of(item)

    def _joins_with_constant(self, func: ast.AST, env: dict[str, VarFact]) -> bool:
        if not isinstance(func, ast.Attribute) or func.attr != "join":
            return False
        separator = self._eval_expr(func.value, env)
        return separator.val_kind == VAL_CONST and isinstance(separator.val, str)

    def _is_stable_builtin(self, node: ast.AST, names: frozenset[str]) -> bool:
        return (
            isinstance(node, ast.Name)
            and node.id in names
            and self._builtin_node_is_stable(node)
        )

    def _iterated_items(self, node: ast.AST, env: dict[str, VarFact]) -> VarFact | None:
        """The collection a call reads to its end at once. ``map`` reads its
        input late, so it counts only here, where nothing can change between."""
        if not isinstance(node, ast.Call) or not self._is_stable_builtin(
            node.func, _MAP_BUILTIN
        ):
            return self._eval_expr(node, env)
        if len(node.args) != 2 or node.keywords:
            return None
        if self._is_stable_builtin(node.args[0], _SCALAR_BUILTINS):
            return _collection_of(FACT_SCALAR_SAFE)
        if self._is_stable_builtin(node.args[0], _TEXT_BUILTIN):
            return self._iterated_items(node.args[1], env)
        return None

    def _eval_call(self, call: ast.Call, env: dict[str, VarFact]) -> VarFact:
        raw_dotted = _dotted_name(call.func)
        resolved = self._resolve_call_name(call)
        read_fact = self._checked_request_read(call, env)
        if read_fact is not None:
            return read_fact
        converted = self._converted_request_value(call, env)
        if converted is not None:
            return converted
        if is_negotiated_choice(call):
            defaults = [*call.args[1:], *(item.value for item in call.keywords)]
            chosen = self._element_fact(call.args[0], env)
            for value in defaults or [ast.Constant(None)]:
                chosen = join_fact(chosen, self._eval_expr(value, env))
            return chosen

        # 1. Explicit untrusted input sources
        if isinstance(call.func, ast.Name) and call.func.id in _UNTRUSTED_CALL_SOURCES:
            return FACT_TAINTED_ALL
        if resolved in _UNTRUSTED_QUALIFIED_SOURCES:
            # Operator environment variables are not treated as browser XSS input
            # (matching xss_flow.py's threat model).
            if resolved in ("os.getenv", "os.environ.get", "os.environ.__getitem__"):
                return VarFact(TAINT_ALL & ~TAINT_XSS, VAL_TOP, None, SAFE_NONE)
            return FACT_TAINTED_ALL
        if self._is_untrusted_request_expr(call.func, env):
            return FACT_TAINTED_ALL
        if (
            isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id == "self"
            and call.func.attr in _TORNADO_REQUEST_METHODS
        ):
            return FACT_TAINTED_ALL

        # 2. Literal dict-slot .get(const_key, default) and constant dict .get(user_key, default)
        if (
            isinstance(call.func, ast.Attribute)
            and call.func.attr == "get"
            and not any(isinstance(a, ast.Starred) for a in call.args)
            and not any(kw.arg is None for kw in call.keywords)
        ):
            slot_get = self._eval_dict_get_slot(call, env)
            if slot_get is not None:
                return slot_get
            base_fact = self._lookup_fact(call.func.value, env)
            if base_fact is not None:
                if len(call.args) >= 2:
                    return join_fact(base_fact, self._eval_expr(call.args[1], env))
                for kw in call.keywords:
                    if kw.arg == "default":
                        return join_fact(base_fact, self._eval_expr(kw.value, env))
                return join_fact(base_fact, _const_fact(None))

        # 3. Scalar coercions: int(x), float(x), bool(x), UUID(x), Decimal(x), len(x)
        if resolved in _SCALAR_CONSTRUCTORS or raw_dotted in _SCALAR_CONSTRUCTORS:
            # Verify builtin/constructor is not shadowed or monkey-patched
            if isinstance(call.func, ast.Name) and call.func.id in _SCALAR_BUILTINS:
                if self._builtin_node_is_stable(call.func):
                    return FACT_SCALAR_SAFE
            elif (
                raw_dotted
                and resolved in _SCALAR_CONSTRUCTORS
                and raw_dotted.split(".")[0] in self._imports
                and self._sanitizer_is_stable(resolved, raw_dotted)
                and self._provider_is_stable(resolved)
            ):
                return FACT_SCALAR_SAFE

        # 3a. str(x) preserves universal safety (e.g., str(int(x)), str(UUID(x)))
        if (
            isinstance(call.func, ast.Name)
            and call.func.id == "str"
            and len(call.args) == 1
            and not call.keywords
            and self._builtin_node_is_stable(call.func)
        ):
            af = self._eval_expr(call.args[0], env)
            if af.taint == TAINT_NONE and (af.safe_flags & _UNIVERSAL_SAFE):
                return VarFact(TAINT_NONE, VAL_TOP, None, af.safe_flags & _UNIVERSAL_SAFE)

        # 3b. next(choices, default) is one of the items or the default
        if (
            isinstance(call.func, ast.Name)
            and call.func.id == "next"
            and len(call.args) in (1, 2)
            and not call.keywords
            and self._builtin_node_is_stable(call.func)
        ):
            facts = [self._eval_expr(arg, env) for arg in call.args]
            item = _item_of(facts[0])
            if item is not None:
                return item if len(facts) == 1 else join_fact(item, facts[1])

        items = self._safe_items_call(call, env)
        if items is not None:
            return items

        # 4. Sink-specific sanitizers (clear ONLY their target sink bits!)
        arg_facts = [self._eval_expr(a, env) for a in call.args]
        kw_facts = [self._eval_expr(kw.value, env) for kw in call.keywords]
        recv_fact = (
            self._eval_expr(call.func.value, env)
            if isinstance(call.func, ast.Attribute)
            else FACT_CLEAN_UNKNOWN
        )
        all_taint = recv_fact.taint
        for f in arg_facts:
            all_taint |= f.taint
        for f in kw_facts:
            all_taint |= f.taint

        if resolved and raw_dotted and self._sanitizer_is_stable(resolved, raw_dotted):
            if self._native_url_builder(resolved, raw_dotted):
                return VarFact(
                    all_taint & ~TAINT_REDIRECT, VAL_TOP, None, SAFE_REDIRECT_URL
                )
            if resolved in _CMD_SANITIZER_CALLS and self._provider_is_stable(resolved):
                return VarFact(all_taint & ~TAINT_CMD, VAL_TOP, None, SAFE_CMD_QUOTED)
            if resolved in _XSS_SANITIZER_CALLS and self._provider_is_stable(resolved):
                xss_ok = True
                if any(isinstance(a, ast.Starred) for a in call.args) or any(
                    kw.arg is None for kw in call.keywords
                ):
                    xss_ok = False
                elif resolved == "bleach.clean":
                    xss_ok = len(call.args) == 1 and not call.keywords
                elif resolved == "html.escape":
                    # ``html.escape(x, quote=False)`` leaves quotes unescaped.
                    if len(call.args) > 2:
                        xss_ok = False
                    elif len(call.args) == 2:
                        ok_q, qv = _literal_value(call.args[1])
                        xss_ok = ok_q and qv is True
                    for kw in call.keywords:
                        if kw.arg != "quote":
                            xss_ok = False
                            break
                        ok_q, qv = _literal_value(kw.value)
                        if not (ok_q and qv is True):
                            xss_ok = False
                            break
                if xss_ok:
                    return VarFact(
                        all_taint & ~TAINT_XSS, VAL_TOP, None, SAFE_HTML_ESCAPED
                    )
            if resolved in _PATH_SANITIZER_CALLS and self._provider_is_stable(resolved):
                return VarFact(all_taint & ~TAINT_PATH, VAL_TOP, None, SAFE_PATH_SANITIZED)
            if resolved in _URL_SANITIZER_CALLS and self._provider_is_stable(resolved):
                has_safe = len(call.args) > 1 or any(
                    kw.arg in ("safe", None) for kw in call.keywords
                )
                if not has_safe:
                    return VarFact(
                        all_taint & ~(TAINT_SSRF | TAINT_REDIRECT),
                        VAL_TOP,
                        None,
                        SAFE_URL_QUOTED,
                    )
            if resolved in _PATH_NORM_CALLS and self._provider_is_stable(resolved):
                # Normalization preserves taint until containment check, but records SAFE_PATH_NORM!
                return VarFact(all_taint, VAL_TOP, None, SAFE_PATH_NORM)

        # Path(...).resolve() marks SAFE_PATH_NORM (still tainted until is_relative_to!)
        if isinstance(call.func, ast.Attribute) and call.func.attr == "resolve":
            return VarFact(all_taint, VAL_TOP, None, recv_fact.safe_flags | SAFE_PATH_NORM)

        # .format(...) preserves safety if template and all args are safe
        if isinstance(call.func, ast.Attribute) and call.func.attr == "format":
            if all_taint == TAINT_NONE and (
                (recv_fact.safe_flags & _UNIVERSAL_SAFE)
                and all((f.safe_flags & _UNIVERSAL_SAFE) for f in arg_facts + kw_facts)
            ):
                fixed = all(
                    f.is_fixed_choice() for f in (recv_fact, *arg_facts, *kw_facts)
                )
                return VarFact(
                    TAINT_NONE,
                    VAL_TOP,
                    None,
                    SAFE_ALLOWLIST | (SAFE_FIXED_CHOICE if fixed else SAFE_NONE),
                )
            return VarFact(all_taint, VAL_TOP, None, SAFE_NONE)

        # String-cleaning methods that preserve safety flags (strip, lower, upper)
        # Note: .replace("..", "") does NOT clear taint!
        if isinstance(call.func, ast.Attribute) and call.func.attr in (
            "strip",
            "lstrip",
            "rstrip",
            "lower",
            "upper",
            "casefold",
        ) and not call.args and not call.keywords:
            return VarFact(recv_fact.taint, VAL_TOP, None, recv_fact.safe_flags)

        # 5. Intra-file bottom-up function summary (lazy on demand!)
        if isinstance(call.func, ast.Name) and call.func.id in self._module_funcs:
            if call.func.id not in self._local_bindings_for(self._active_func):
                summary = self._get_summary(call.func.id)
                if summary is not None:
                    if summary.requires_plain_text_args:
                        if self._summarizing_depth > 0:
                            self._summary_saw_plain_text_req = True
                        elif not passthrough_args_proven_plain_text(
                            self, summary, call, arg_facts, kw_facts
                        ):
                            summary = None
                    if summary is not None:
                        return self._apply_summary(summary, call, arg_facts, kw_facts)

        # 6. Cross-file imported project function summary (bounded & sound!)
        if raw_dotted and self.file_path and self.project_root:
            cross_summary = resolve_cross_file_summary(
                self, call, raw_dotted, arg_facts, kw_facts
            )
            if cross_summary is not None:
                return self._apply_summary(cross_summary, call, arg_facts, kw_facts)

        # Default conservative propagation
        return VarFact(all_taint, VAL_TOP, None, SAFE_NONE)

    def _apply_summary(
        self,
        summary: FuncSummary,
        call: ast.Call,
        arg_facts: list[VarFact],
        kw_facts: list[VarFact],
    ) -> VarFact:
        has_starred = any(isinstance(a, ast.Starred) for a in call.args)
        has_kw_unpack = any(kw.arg is None for kw in call.keywords)
        if summary.const_fact is not None and not has_starred and not has_kw_unpack:
            return summary.const_fact

        taint = summary.fresh_ret_mask
        # Positional arguments (stop positional matching at first *starred or pos_param_count)
        saw_starred = False
        pos_limit = (
            summary.pos_param_count
            if summary.pos_param_count > 0 or not summary.param_names
            else 0
        )
        for idx, af in enumerate(arg_facts):
            if isinstance(call.args[idx], ast.Starred):
                saw_starred = True
                taint |= af.taint
                continue
            if not saw_starred and idx < pos_limit and idx < len(summary.param_ret_masks):
                taint |= af.taint & summary.param_ret_masks[idx]
            else:
                taint |= af.taint

        # Keyword arguments
        name_to_idx = {n: i for i, n in enumerate(summary.param_names)}
        for kw, kf in zip(call.keywords, kw_facts):
            if kw.arg is not None and kw.arg in name_to_idx:
                taint |= kf.taint & summary.param_ret_masks[name_to_idx[kw.arg]]
            else:
                taint |= kf.taint

        safe = summary.ret_safe_flags if taint == TAINT_NONE else SAFE_NONE
        if not (taint & TAINT_PATH):
            safe |= summary.ret_safe_flags & (SAFE_PATH_CONTAINED | SAFE_PATH_SANITIZED)
        if not (taint & TAINT_REDIRECT):
            # An internal URL may still carry user data to other sink types.
            safe |= summary.ret_safe_flags & SAFE_REDIRECT_URL
        if not (taint & (TAINT_SSRF | TAINT_REDIRECT)):
            safe |= summary.ret_safe_flags & (SAFE_URL_ALLOWLISTED | SAFE_URL_QUOTED)
        if not (taint & TAINT_XSS):
            safe |= summary.ret_safe_flags & SAFE_HTML_ESCAPED
        if not (taint & TAINT_CMD):
            safe |= summary.ret_safe_flags & SAFE_CMD_QUOTED
        return VarFact(taint, VAL_TOP, None, safe)

    # -----------------------------------------------------------------------
    # Static Condition Evaluation (for Dead-Branch Pruning)
    # -----------------------------------------------------------------------
    def _eval_static_truth(
        self, cond: ast.AST, env: dict[str, VarFact]
    ) -> bool | None:
        """Return True/False if ``cond`` has a definite static truth value."""
        if isinstance(cond, ast.Constant):
            return bool(cond.value)
        if isinstance(cond, ast.Name):
            # Imported flags (including typing.TYPE_CHECKING) need provider
            # and binding provenance before they can prove code unreachable.
            fact = env.get(cond.id)
            if fact is not None and fact.val_kind == VAL_CONST:
                return bool(fact.val)
            return None
        if isinstance(cond, ast.UnaryOp) and isinstance(cond.op, ast.Not):
            inner = self._eval_static_truth(cond.operand, env)
            return None if inner is None else (not inner)
        if isinstance(cond, ast.BoolOp):
            is_and = isinstance(cond.op, ast.And)
            unknown = False
            for v in cond.values:
                tv = self._eval_static_truth(v, env)
                if is_and and tv is False:
                    return False
                if not is_and and tv is True:
                    return True
                if tv is None:
                    unknown = True
            return None if unknown else is_and
        if isinstance(cond, ast.Compare) and len(cond.ops) == 1:
            lf = self._eval_expr(cond.left, env)
            rf = self._eval_expr(cond.comparators[0], env)
            op = cond.ops[0]
            if lf.val_kind == VAL_CONST and rf.val_kind == VAL_CONST:
                return _eval_const_compare(op, lf.val, rf.val)
            # Check membership against constant collection when left is const
            if lf.val_kind == VAL_CONST and isinstance(op, (ast.In, ast.NotIn)):
                coll = self._resolve_const_collection(cond.comparators[0], env)
                if coll is not None:
                    member = lf.val in coll
                    return member if isinstance(op, ast.In) else (not member)
        return None

    def _lookup_fact(
        self, table: ast.AST, env: dict[str, VarFact]
    ) -> VarFact | None:
        """What a lookup in a constant mapping returns. Other code can still
        change a named mapping, so only an inline one is a fixed choice."""
        if isinstance(table, ast.Dict):
            values = _literal_dict_values(table)
            return None if values is None else _one_of(values)
        name = _dotted_name(table)
        values = self._resolve_const_dict_values(name, env) if name else None
        if values is None:
            return None
        fact = _one_of(values)
        return VarFact(fact.taint, fact.val_kind, fact.val, SAFE_ALLOWLIST)

    def _checked_request_read(
        self, node: ast.AST, env: dict[str, VarFact]
    ) -> VarFact | None:
        """The fact a check on this same request field left behind."""
        if _CHECKED_READS not in env:
            return None
        key = request_read_key(node)
        if key is None:
            return None
        fact = env.get(_CHECKED_READ_PREFIX + key)
        if fact is None:
            return None
        default = request_read_default(node)
        return fact if default is None else join_fact(fact, self._eval_expr(default, env))

    def _narrow_request_read(
        self, env: dict[str, VarFact], node: ast.AST, fact: VarFact
    ) -> bool:
        """``request.args["sort"] in ALLOWED`` vouches for later reads of
        that field: the parsed request is immutable, and the function neither
        replaces nor writes to it."""
        key = request_read_key(node)
        if key is None or self._writes_request(self._active_func):
            return False
        env[_CHECKED_READS] = FACT_SCALAR_SAFE
        env[_CHECKED_READ_PREFIX + key] = fact
        return True

    def _writes_request(self, func: ast.AST | None) -> bool:
        key = id(func)
        written = self._request_writers.get(key)
        if written is None:
            written = func is None or writes_request(func)
            self._request_writers[key] = written
        return written

    def _resolve_const_dict_values(
        self, name: str, env: dict[str, VarFact] | None = None
    ) -> frozenset | None:
        if "." not in name:
            if env is not None and name in env:
                fact = env[name]
                if fact.val_kind == VAL_DICT_CONST and isinstance(fact.val, tuple):
                    return fact.val[1]
                return None
            local_val = self._const_dict_values.get(name)
            if local_val is not None:
                return local_val
        if self.file_path and self.project_root:
            return resolve_cross_file_constant(self, name, "dict_values")
        return None

    def _resolve_const_collection_with_origin(
        self, node: ast.AST, env: dict[str, VarFact] | None = None
    ) -> tuple[frozenset | None, bool]:
        """Return ``(collection, is_cross_file)``."""
        coll = self._literal_collection_checked(node)
        if coll is not None:
            return coll, False
        if isinstance(node, ast.Name):
            if env is not None and node.id in env:
                fact = env[node.id]
                if fact.val_kind == VAL_COLLECTION:
                    return fact.val, False
                if fact.val_kind == VAL_DICT_CONST and isinstance(fact.val, tuple):
                    return fact.val[0], False
                return None, False
            local_coll = self._const_collections.get(node.id)
            if local_coll is not None:
                return local_coll, False
            if self.file_path and self.project_root:
                return resolve_cross_file_constant(self, node.id, "collection"), True
            return None, False
        if isinstance(node, ast.Attribute) and self.file_path and self.project_root:
            dotted = _dotted_name(node)
            if dotted:
                return resolve_cross_file_constant(self, dotted, "collection"), True
            return None, False
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "keys"
            and not node.args
        ):
            target_ref = _dotted_name(node.func.value)
            if not target_ref:
                return None, False
            if "." not in target_ref:
                if env is not None and target_ref in env:
                    fact = env[target_ref]
                    if fact.val_kind == VAL_DICT_CONST and isinstance(fact.val, tuple):
                        return fact.val[0], False
                    return None, False
                local_coll = self._const_collections.get(target_ref)
                if local_coll is not None:
                    return local_coll, False
            if self.file_path and self.project_root:
                return resolve_cross_file_constant(self, target_ref, "collection"), True
        return None, False

    def _resolve_const_collection(
        self, node: ast.AST, env: dict[str, VarFact] | None = None
    ) -> frozenset | None:
        return self._resolve_const_collection_with_origin(node, env)[0]

    def _urlparse_attr_target(
        self, node: ast.AST, env: dict[str, VarFact]
    ) -> tuple[str, str] | None:
        """Resolve ``p.scheme`` / ``p.hostname`` / ``p.netloc`` (or inline
        ``urlparse(u).scheme``) back to ``(url_var, attr)``."""
        if not isinstance(node, ast.Attribute):
            return None
        if node.attr not in ("scheme", "hostname", "netloc"):
            return None
        if isinstance(node.value, ast.Name):
            origin = env.get(f"\0url:{node.value.id}")
            if origin is not None and origin.val_kind == VAL_CONST and isinstance(origin.val, str):
                return origin.val, node.attr
        elif isinstance(node.value, ast.Call):
            src = self._extract_urlparse_source(node.value)
            if src is not None:
                return src, node.attr
        return None

    def _narrow_urlparse_compare(
        self,
        env: dict[str, VarFact],
        attr_node: ast.AST,
        allowed_values: frozenset,
    ) -> bool:
        target = self._urlparse_attr_target(attr_node, env)
        if target is None or not allowed_values:
            return False
        src_var, attr = target
        if attr == "scheme":
            if all(isinstance(v, str) and v.lower() in _SAFE_HTTP_SCHEMES for v in allowed_values):
                env[f"\0url_scheme:{src_var}"] = FACT_SCALAR_SAFE
        elif attr in ("hostname", "netloc"):
            if all(isinstance(v, str) and bool(v) for v in allowed_values):
                env[f"\0url_host:{src_var}"] = FACT_ALLOWLIST_SAFE
        else:
            return False

        # Upgrade ``src_var`` ONLY when BOTH scheme (http/https) AND
        # host/netloc allowlists hold simultaneously on all paths!
        if f"\0url_scheme:{src_var}" in env and f"\0url_host:{src_var}" in env:
            cur = env.get(src_var, FACT_TAINTED_ALL)
            env[src_var] = VarFact(
                cur.taint & ~(TAINT_SSRF | TAINT_REDIRECT),
                cur.val_kind,
                cur.val,
                cur.safe_flags | SAFE_URL_ALLOWLISTED | SAFE_REDIRECT_URL,
            )
        return True

    # -----------------------------------------------------------------------
    # Sound Edge-Predicate Narrowing
    # -----------------------------------------------------------------------
    def _narrow_state(
        self, env: dict[str, VarFact], cond: ast.AST, branch_is_true: bool
    ) -> dict[str, VarFact]:
        """Refine ``env`` along an edge where ``cond`` evaluates to ``branch_is_true``."""
        out = dict(env)
        self._apply_narrowing(out, cond, branch_is_true)
        return out

    def _apply_narrowing(
        self, env: dict[str, VarFact], cond: ast.AST, holds: bool
    ) -> None:
        if isinstance(cond, ast.NamedExpr):
            self._apply_narrowing(env, cond.target, holds)
            return

        # Handle negation: ``not e`` flips ``holds``.
        if isinstance(cond, ast.UnaryOp) and isinstance(cond.op, ast.Not):
            self._apply_narrowing(env, cond.operand, not holds)
            return

        # De Morgan & disjunctive join for BoolOp:
        #   (a and b) is True  => a is True AND b is True
        #   (a or b)  is False => a is False AND b is False
        #   (a or b)  is True  => join(narrow(env, a, True), narrow(env, b, True))
        #   (a and b) is False => join(narrow(env, a, False), narrow(env, b, False))
        if isinstance(cond, ast.BoolOp):
            if (isinstance(cond.op, ast.And) and holds) or (
                isinstance(cond.op, ast.Or) and not holds
            ):
                for part in cond.values:
                    self._apply_narrowing(env, part, holds)
            elif len(cond.values) <= _MAX_ALLOW_SET:
                joined: dict[str, VarFact] | None = None
                for part in cond.values:
                    branch_env = dict(env)
                    self._apply_narrowing(branch_env, part, holds)
                    joined = branch_env if joined is None else join_env(joined, branch_env)
                if joined is not None:
                    env.clear()
                    env.update(joined)
            return

        if isinstance(cond, ast.Name) and not holds:
            fact = env.get(cond.id)
            if fact is not None and fact.val_kind not in _CONTAINER_KINDS:
                env[cond.id] = self._falsy_fact(cond, fact)
            return

        # Comparisons: x in ALLOWED, x not in ALLOWED, x == CONST, x != CONST,
        # commonpath([base, p]) == base, match_obj is not None
        if isinstance(cond, ast.Compare) and len(cond.ops) == 1:
            op = cond.ops[0]
            left = cond.left
            if isinstance(left, ast.NamedExpr):
                left = left.target
            right = cond.comparators[0]

            # ``regex.fullmatch(x) is not None`` / ``is None``
            if isinstance(op, (ast.IsNot, ast.Is)) and (
                isinstance(right, ast.Constant) and right.value is None
            ):
                eff_holds = holds if isinstance(op, ast.IsNot) else (not holds)
                if eff_holds:
                    self._narrow_call_predicate(env, left)
                return

            # ``x in CONST_COLL`` (holds=True) or ``x not in CONST_COLL`` (holds=False)
            if isinstance(op, (ast.In, ast.NotIn)):
                in_holds = holds if isinstance(op, ast.In) else (not holds)
                if not in_holds:
                    return
                characters = self._known_characters(right, env)
                if isinstance(left, ast.Name) and characters is not None:
                    self._narrow_to_part_of_text(env, left.id, characters)
                else:
                    coll, is_cross_file = self._resolve_const_collection_with_origin(
                        right, env
                    )
                    if coll is not None:
                        if isinstance(left, ast.Name):
                            if is_cross_file:
                                if self._summarizing_depth > 0:
                                    self._summary_saw_plain_text_req = True
                                elif not expr_is_proven_plain_text(
                                    self, left, env.get(left.id), cond
                                ):
                                    return
                            # Sound allowlist narrowing! (Never triggers for ``".." not in p``
                            # because ``left`` is a literal constant, NOT a variable, AND
                            # ``in_holds`` is False for ``not in`` when ``holds=True``!)
                            env[left.id] = _one_of(coll)
                        elif not (
                            not is_cross_file
                            and self._narrow_request_read(env, left, _one_of(coll))
                        ):
                            self._narrow_urlparse_compare(env, left, coll)
                return

            # ``x == CONST`` (holds=True) or ``x != CONST`` (holds=False)
            if isinstance(op, (ast.Eq, ast.NotEq)):
                eq_holds = holds if isinstance(op, ast.Eq) else (not holds)
                if not eq_holds:
                    return
                # Check commonpath([base, p]) == base
                if self._narrow_commonpath_eq(env, left, right) or self._narrow_commonpath_eq(
                    env, right, left
                ):
                    return
                ok_r, lit_r = _literal_value(right)
                if ok_r:
                    if isinstance(left, ast.Name):
                        env[left.id] = _equal_to(lit_r)
                        return
                    if self._narrow_request_read(env, left, _equal_to(lit_r)):
                        return
                    if self._narrow_urlparse_compare(env, left, frozenset((lit_r,))):
                        return
                ok_l, lit_l = _literal_value(left)
                if ok_l:
                    if isinstance(right, ast.Name):
                        env[right.id] = _equal_to(lit_l)
                        return
                    if self._narrow_urlparse_compare(env, right, frozenset((lit_l,))):
                        return
                return

        if not holds:
            return

        # Positive call predicates: isinstance, isdigit/isalnum/isidentifier,
        # regex fullmatch, is_relative_to, realpath.startswith(base + os.sep)
        if isinstance(cond, ast.Call):
            self._narrow_call_predicate(env, cond)

    @staticmethod
    def _narrow_to_part_of_text(
        env: dict[str, VarFact], name: str, text: str
    ) -> None:
        """``char in "-_"`` holds only for characters of that text."""
        if re.fullmatch(r"[A-Za-z0-9_-]+", text):
            env[name] = FACT_IDENT_SAFE
        elif "/" not in text and "\\" not in text:
            fact = env.get(name, FACT_TAINTED_ALL)
            env[name] = VarFact(
                fact.taint & ~TAINT_PATH, VAL_TOP, None, SAFE_PATH_SANITIZED
            )

    def _narrow_call_predicate(
        self, env: dict[str, VarFact], call: ast.AST
    ) -> None:
        if not isinstance(call, ast.Call):
            return

        # 1. isinstance(x, (int, float, bool, UUID, Decimal))
        if (
            isinstance(call.func, ast.Name)
            and call.func.id == "isinstance"
            and len(call.args) == 2
            and not call.keywords
            and self._builtin_node_is_stable(call.func)
            and isinstance(call.args[0], ast.Name)
            and self._is_scalar_type_spec(call.args[1])
        ):
            env[call.args[0].id] = FACT_SCALAR_SAFE
            return

        # 1b. Django url_has_allowed_host_and_scheme(url, allowed_hosts=...)
        raw_dotted = _dotted_name(call.func)
        resolved = self._resolve_call_name(call)
        if (
            resolved == "django.utils.http.url_has_allowed_host_and_scheme"
            and raw_dotted
            and raw_dotted.split(".")[0] in self._imports
        ):
            if self._sanitizer_is_stable(resolved, raw_dotted) and self._provider_is_stable(resolved):
                target_arg = call.args[0] if call.args else None
                if target_arg is None:
                    for kw in call.keywords:
                        if kw.arg == "url":
                            target_arg = kw.value
                            break
                if isinstance(target_arg, ast.Name):
                    cur = env.get(target_arg.id, FACT_TAINTED_ALL)
                    env[target_arg.id] = VarFact(
                        cur.taint & ~TAINT_REDIRECT,
                        cur.val_kind,
                        cur.val,
                        cur.safe_flags | SAFE_REDIRECT_URL,
                    )
                return

        # 2. x.isdigit() / x.isnumeric() / x.isdecimal() / x.isalnum() / x.isidentifier()
        if (
            isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
            and not call.args
            and not call.keywords
        ):
            name = call.func.value.id
            attr = call.func.attr
            if attr in _DIGIT_METHODS:
                env[name] = FACT_SCALAR_SAFE
                return
            if attr in _IDENT_METHODS:
                env[name] = FACT_IDENT_SAFE
                return

        # 3. Path containment: p.is_relative_to(base) (ONLY if p is normalized or .resolve()!)
        if (
            isinstance(call.func, ast.Attribute)
            and call.func.attr == "is_relative_to"
            and len(call.args) == 1
        ):
            base_fact = self._eval_expr(call.args[0], env)
            if not base_fact.is_tainted_for(TAINT_PATH):
                target_name, is_norm = self._extract_normalized_path_var(
                    call.func.value, env
                )
                if target_name and is_norm:
                    cur = env.get(target_name, FACT_TAINTED_ALL)
                    env[target_name] = VarFact(
                        cur.taint & ~TAINT_PATH,
                        cur.val_kind,
                        cur.val,
                        cur.safe_flags | SAFE_PATH_CONTAINED,
                    )
                return

        # 4. Normalized path startswith(base + os.sep) (STRICT: rejects bare startswith(base)!)
        if (
            isinstance(call.func, ast.Attribute)
            and call.func.attr == "startswith"
            and len(call.args) == 1
        ):
            prefix_arg = call.args[0]
            prefix_fact = self._eval_expr(prefix_arg, env)
            if not prefix_fact.is_tainted_for(TAINT_PATH) and _is_separator_suffix_expr(
                prefix_arg, env
            ):
                target_name, is_norm = self._extract_normalized_path_var(
                    call.func.value, env
                )
                if target_name and is_norm:
                    cur = env.get(target_name, FACT_TAINTED_ALL)
                    env[target_name] = VarFact(
                        cur.taint & ~TAINT_PATH,
                        cur.val_kind,
                        cur.val,
                        cur.safe_flags | SAFE_PATH_CONTAINED,
                    )
                return

        # 5. Strict regex allowlist: re.fullmatch(PAT, x) or PAT.fullmatch(x)
        self._narrow_regex_allowlist(env, call)

    def _narrow_commonpath_eq(
        self, env: dict[str, VarFact], call_node: ast.AST, base_node: ast.AST
    ) -> bool:
        if not isinstance(call_node, ast.Call):
            return False
        resolved = self._resolve_call_name(call_node)
        if resolved not in ("os.path.commonpath", "commonpath"):
            return False
        if len(call_node.args) != 1 or not isinstance(
            call_node.args[0], (ast.List, ast.Tuple)
        ):
            return False
        elts = call_node.args[0].elts
        if len(elts) != 2:
            return False
        base_fact = self._eval_expr(base_node, env)
        if base_fact.is_tainted_for(TAINT_PATH):
            return False
        for elt in elts:
            target_name, is_norm = self._extract_normalized_path_var(elt, env)
            if target_name and is_norm:
                cur = env.get(target_name, FACT_TAINTED_ALL)
                env[target_name] = VarFact(
                    cur.taint & ~TAINT_PATH,
                    cur.val_kind,
                    cur.val,
                    cur.safe_flags | SAFE_PATH_CONTAINED,
                )
                return True
        return False

    def _extract_normalized_path_var(
        self, node: ast.AST, env: dict[str, VarFact]
    ) -> tuple[str | None, bool]:
        """Return (var_name, is_normalized) for ``p`` or ``os.path.realpath(p)``."""
        if isinstance(node, ast.Name):
            cur = env.get(node.id)
            return node.id, bool(cur and (cur.safe_flags & SAFE_PATH_NORM))
        if isinstance(node, ast.Call):
            # str(p) wrapper
            if (
                isinstance(node.func, ast.Name)
                and node.func.id == "str"
                and len(node.args) == 1
                and self._builtin_node_is_stable(node.func)
            ):
                return self._extract_normalized_path_var(node.args[0], env)
            resolved = self._resolve_call_name(node)
            if resolved in _PATH_NORM_CALLS and len(node.args) == 1:
                if isinstance(node.args[0], ast.Name):
                    return node.args[0].id, True
            if isinstance(node.func, ast.Attribute) and node.func.attr == "resolve":
                inner = node.func.value
                if isinstance(inner, ast.Name):
                    return inner.id, True
                if isinstance(inner, ast.Call) and len(inner.args) == 1:
                    if isinstance(inner.args[0], ast.Name):
                        return inner.args[0].id, True
        return None, False

    def _narrow_regex_allowlist(
        self, env: dict[str, VarFact], call: ast.Call
    ) -> None:
        if self._dynamic_rebind or self._computed_attr_writes:
            return
        if self._is_shadowed_stdlib("re"):
            return
        local_bindings = self._local_bindings_for(self._active_func)
        if "*" in local_bindings:
            return
        pattern: str | None = None
        target: ast.AST | None = None
        is_fullmatch = False

        raw_dotted = _dotted_name(call.func)
        resolved = self._resolve_call_name(call)
        if (
            resolved in ("re.fullmatch", "re.match")
            and raw_dotted
            and len(call.args) >= 2
            and not isinstance(call.args[0], ast.Starred)
            and not isinstance(call.args[1], ast.Starred)
            and self._sanitizer_is_stable(resolved, raw_dotted)
            and self._provider_is_stable(resolved)
            and raw_dotted.split(".")[0] in self._imports
        ):
            if self._regex_flags_are_safe(call, pattern_pos=1):
                ok, pat = _literal_value(call.args[0])
                if ok and isinstance(pat, str):
                    pattern = pat
                    target = call.args[1]
                    is_fullmatch = resolved == "re.fullmatch"
        elif (
            isinstance(call.func, ast.Attribute)
            and call.func.attr in ("fullmatch", "match")
            and len(call.args) == 1
            and not call.keywords
            and not isinstance(call.args[0], ast.Starred)
        ):
            regex_ref = _dotted_name(call.func.value)
            if (
                isinstance(call.func.value, ast.Name)
                and call.func.value.id in self._const_regexes
                and call.func.value.id not in local_bindings
                and call.func.value.id not in self._rebound_names
                and self._provider_is_stable("re.compile")
            ):
                pattern = self._const_regexes[call.func.value.id]
                target = call.args[0]
                is_fullmatch = call.func.attr == "fullmatch"
            elif regex_ref and self.file_path and self.project_root:
                cross_pat = resolve_cross_file_constant(self, regex_ref, "regex")
                if isinstance(cross_pat, str):
                    pattern = cross_pat
                    target = call.args[0]
                    is_fullmatch = call.func.attr == "fullmatch"

        if pattern is None or not isinstance(target, ast.Name):
            return
        cleared = _classify_allowlist_regex(pattern, fullmatch=is_fullmatch)
        if not cleared:
            return
        cur = env.get(target.id, FACT_TAINTED_ALL)
        new_taint = cur.taint & ~cleared
        new_safe = cur.safe_flags | (SAFE_IDENTIFIER if cleared == TAINT_ALL else SAFE_NONE)
        env[target.id] = VarFact(new_taint, cur.val_kind, cur.val, new_safe)

    def _is_scalar_type_spec(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Tuple):
            return bool(node.elts) and all(
                self._is_scalar_type_spec(e) for e in node.elts
            )
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            return self._is_scalar_type_spec(node.left) and self._is_scalar_type_spec(
                node.right
            )
        dotted = _dotted_name(node)
        if not dotted:
            return False
        if dotted in _SCALAR_TYPE_NAMES:
            return True
        mapped = self._imports.get(dotted.split(".")[0])
        if mapped:
            rest = dotted.split(".")[1:]
            full = f"{mapped}.{'.'.join(rest)}" if rest else mapped
            return full in _SCALAR_TYPE_NAMES
        return False


def _has_pytest_fixture_decorator(
    fnode: ast.FunctionDef | ast.AsyncFunctionDef,
) -> bool:
    for dec in fnode.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        dn = _dotted_name(target) or ""
        if dn == "fixture" or dn.endswith(".fixture"):
            return True
    return False


def _function_param_spec(
    fnode: ast.FunctionDef | ast.AsyncFunctionDef, *, keep_self: bool = False
) -> tuple[tuple[str, ...], int]:
    """Return ``(all_param_names, positional_param_count)``."""
    fn_args = getattr(fnode, "args", None)
    if fn_args is None:
        return (), 0
    pos_args = [
        *(getattr(fn_args, "posonlyargs", ()) or ()),
        *(getattr(fn_args, "args", ()) or ()),
    ]
    other_args = list(getattr(fn_args, "kwonlyargs", ()) or ())
    if fn_args.vararg:
        other_args.append(fn_args.vararg)
    if fn_args.kwarg:
        other_args.append(fn_args.kwarg)
    if keep_self:
        pos_names = [a.arg for a in pos_args if a.arg]
        other_names = [a.arg for a in other_args if a.arg]
    else:
        pos_names = [a.arg for a in pos_args if a.arg and a.arg not in ("self", "cls")]
        other_names = [a.arg for a in other_args if a.arg and a.arg not in ("self", "cls")]
    return tuple(pos_names + other_names), len(pos_names)


def _function_param_names(fnode: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[str, ...]:
    return _function_param_spec(fnode, keep_self=False)[0]


def _root_name(node: ast.AST) -> str | None:
    cur = node
    while isinstance(cur, (ast.Attribute, ast.Subscript)):
        cur = cur.value
    if isinstance(cur, ast.Name):
        return cur.id
    return None


def _looks_like_path_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.Call):
        dn = _dotted_name(node.func) or ""
        return dn.endswith(("Path", "PurePath", "PurePosixPath", "PureWindowsPath"))
    return False


_NO_FOLD = object()


def _fold_binop(op: ast.operator, left: object, right: object) -> object:
    try:
        if isinstance(op, ast.Add) and (
            (isinstance(left, str) and isinstance(right, str))
            or (
                isinstance(left, (int, float))
                and isinstance(right, (int, float))
                and not isinstance(left, bool)
                and not isinstance(right, bool)
            )
        ):
            return left + right
        if isinstance(op, ast.Sub) and isinstance(left, (int, float)) and isinstance(right, (int, float)):
            return left - right
        if isinstance(op, ast.Mult) and isinstance(left, (int, float)) and isinstance(right, (int, float)):
            return left * right
        if isinstance(op, ast.Mod) and isinstance(left, str) and isinstance(right, (str, int, float)):
            return left % right
    except Exception:
        return _NO_FOLD
    return _NO_FOLD


def _eval_const_compare(op: ast.cmpop, left: object, right: object) -> bool | None:
    try:
        if isinstance(op, ast.Eq):
            return left == right
        if isinstance(op, ast.NotEq):
            return left != right
        if isinstance(op, ast.Is):
            return left is right
        if isinstance(op, ast.IsNot):
            return left is not right
        if isinstance(op, ast.Lt):
            return bool(left < right)
        if isinstance(op, ast.LtE):
            return bool(left <= right)
        if isinstance(op, ast.Gt):
            return bool(left > right)
        if isinstance(op, ast.GtE):
            return bool(left >= right)
    except TypeError:
        return None
    return None


def get_module_cfg_taint_engine(
    tree: ast.AST, file_path: str | os.PathLike | None = "", *, project_root=None
) -> ModuleCFGTaintEngine:
    """Retrieve or build cached ``ModuleCFGTaintEngine`` for ``tree``."""
    key = id(tree)
    path_str = os.fspath(file_path) if file_path else ""
    root = os.fspath(project_root) if project_root is not None else None
    active_session = in_python_ast_cache_session()
    with _ENGINE_CACHE_LOCK:
        cached = _ENGINE_CACHE.get(key)
        if (
            cached is not None
            and cached.tree is tree
            and cached.file_path == path_str
            and cached.project_root == root
            # Standalone callers can change a provider between uses of the
            # same AST. Only a scan session fixes that project inventory.
            and (
                active_session
                or (
                    not cached._url_builder_providers
                    and not cached._cross_file_used
                    and not cached._provider_stability
                )
            )
        ):
            _ENGINE_CACHE.move_to_end(key)
            return cached
    engine = ModuleCFGTaintEngine(tree, path_str, project_root=root)
    with _ENGINE_CACHE_LOCK:
        while len(_ENGINE_CACHE) >= _MAX_ENGINE_CACHE:
            _ENGINE_CACHE.popitem(last=False)
        _ENGINE_CACHE[key] = engine
    return engine
