"""Standard-library methods of text, numbers and fixed collections.

``call`` returns what a method evaluates to and what its receiver holds
afterwards. It returns None for a receiver it has no facts about.
"""

from __future__ import annotations

from dataclasses import replace

from ._security_bindings import (
    EMPTY_TEXT,
    FIXED,
    FIXED_ITEMS,
    NUMBER,
    NUMBER_TEXT,
    REMOTE_TEXT,
    REQUEST_TEXT,
    STRING,
    UNKNOWN,
    Value,
    joined,
    merged,
    unwrap,
)
from .value_facts import (
    WRAPPED_PATHS,
    appended,
    computed,
    fixed,
    fixed_collection,
    inert,
    number,
    one_of,
    released,
    spliced,
    truth,
)

# Methods that return the whole text they are called on.
VIEWS = frozenset(
    {
        "as_ref",
        "as_str",
        "clone",
        "deref",
        "into_owned",
        "to_owned",
        "to_string",
    }
)
_SHORTENED_OR_RECASED = frozenset(
    {
        "to_ascii_lowercase",
        "to_ascii_uppercase",
        "to_lowercase",
        "to_uppercase",
        "trim",
        "trim_end",
        "trim_left",
        "trim_right",
        "trim_start",
    }
)
_PREDICATES = frozenset(
    {
        "all",
        "any",
        "contains",
        "contains_key",
        "ends_with",
        "eq",
        "eq_ignore_ascii_case",
        "is_ascii",
        "is_char_boundary",
        "is_empty",
        "is_err",
        "is_none",
        "is_ok",
        "is_some",
        "ne",
        "starts_with",
    }
)
# ``&self`` methods: whatever they return, the receiver keeps its text.
TEXT_READS = (
    VIEWS
    | _SHORTENED_OR_RECASED
    | _PREDICATES
    | frozenset(
        {
            "as_bytes",
            "as_os_str",
            "bytes",
            "char_indices",
            "chars",
            "cmp",
            "encode_utf16",
            "escape_debug",
            "escape_default",
            "find",
            "get",
            "into_bytes",
            "len",
            "lines",
            "match_indices",
            "matches",
            "parse",
            "partial_cmp",
            "repeat",
            "replace",
            "replacen",
            "rfind",
            "rsplit",
            "rsplit_once",
            "split",
            "split_ascii_whitespace",
            "split_at",
            "split_once",
            "split_terminator",
            "split_whitespace",
            "splitn",
            "strip_prefix",
            "strip_suffix",
            "trim_end_matches",
            "trim_matches",
            "trim_start_matches",
        }
    )
)
_APPENDS = frozenset({"extend", "push", "push_str", "write_char", "write_str"})
_SPLICES = frozenset({"insert", "insert_str", "replace_range"})
_SAME_COLLECTION = frozenset(
    {
        "as_ref",
        "as_slice",
        "borrow",
        "clone",
        "cloned",
        "collect",
        "copied",
        "dedup",
        "filter",
        "into_iter",
        "into_keys",
        "into_values",
        "iter",
        "keys",
        "peekable",
        "rev",
        "reverse",
        "skip",
        "skip_while",
        "sort",
        "sort_unstable",
        "take_while",
        "to_owned",
        "to_vec",
        "values",
    }
)
_ONE_ITEM = frozenset(
    {
        "find",
        "first",
        "get",
        "get_key_value",
        "last",
        "max",
        "min",
        "next",
        "next_back",
        "nth",
        "ok",
        "rfind",
        "unwrap_or_default",
    }
)
_SAME_ITEM = VIEWS | {
    "as_deref",
    "cloned",
    "copied",
    "expect",
    "filter",
    "unwrap",
}
_COUNTS = frozenset({"count", "len"})
_COLLECTION_READS = frozenset(
    {
        "binary_search",
        "chain",
        "chunks",
        "concat",
        "enumerate",
        "for_each",
        "join",
        "position",
        "windows",
        "zip",
    }
)
_SAME_NUMBER_TYPE = frozenset(
    {
        "abs",
        "ceil",
        "clamp",
        "clone",
        "div_euclid",
        "floor",
        "max",
        "min",
        "pow",
        "powf",
        "powi",
        "rem_euclid",
        "round",
        "saturating_add",
        "saturating_mul",
        "saturating_sub",
        "signum",
        "sqrt",
        "to_owned",
        "trunc",
        "wrapping_add",
        "wrapping_mul",
        "wrapping_sub",
    }
)
_CHECKED_NUMBER = frozenset(
    {"checked_add", "checked_div", "checked_mul", "checked_rem", "checked_sub"}
)
# Methods whose result can be what the closure they receive returns.
_CLOSURE_RESULTS = frozenset(
    {
        "and_then",
        "filter_map",
        "find_map",
        "flat_map",
        "fold",
        "map",
        "map_or",
        "map_or_else",
        "map_while",
        "or_else",
        "reduce",
        "scan",
        "then",
        "try_fold",
        "unwrap_or_else",
    }
)
_TEXT_KINDS = frozenset({REQUEST_TEXT, REMOTE_TEXT, STRING, NUMBER_TEXT})
_WRAPPED_NUMBERS = frozenset({"option_" + NUMBER, "result_" + NUMBER})
_WRAPPED_TEXT = frozenset({"option_" + REQUEST_TEXT, "result_" + REQUEST_TEXT})
_CHECKED_FIXED = "result_" + FIXED
_MODELLED = _WRAPPED_NUMBERS | {NUMBER, NUMBER_TEXT, STRING, FIXED, FIXED_ITEMS}


def _changed_text(receiver, name, args):
    """Methods that write to a ``String``."""
    if name in _APPENDS and len(args) == 1:
        return UNKNOWN, appended(receiver, args)
    if name in _SPLICES and len(args) == 2:
        return UNKNOWN, spliced(receiver, args[1:])
    if name == "clone_from" and len(args) == 1:
        return UNKNOWN, args[0]
    if name == "replace" and len(args) == 1:
        return receiver, released(receiver, *args)
    return None


def _same_text(receiver, name):
    """The text itself, its length, or None for every other method."""
    if name in VIEWS:
        return receiver
    if name in _SHORTENED_OR_RECASED:
        return replace(receiver, literal=None)
    return number(receiver) if name == "len" else None


def _text(receiver, name, args):
    changed = _changed_text(receiver, name, args)
    if changed is not None or receiver.kind == EMPTY_TEXT:
        return changed
    same = None if args else _same_text(receiver, name)
    if same is not None:
        return same, receiver
    if name in _PREDICATES:
        return truth((receiver, *args)), _after_read(receiver, name)
    if receiver.kind in {STRING, NUMBER_TEXT} and name not in TEXT_READS:
        return None, released(receiver)
    return None


def _after_read(receiver, name):
    """Checks other than these end the proof that SQL text is unaltered: a
    prefix or character test can be the program's own validation."""
    if receiver.kind in {REQUEST_TEXT, REMOTE_TEXT} and name != "is_empty":
        return replace(receiver, kind=None)
    return receiver


def _collection(receiver, name, args):
    values = (receiver, *args)
    if name in _SAME_COLLECTION:
        return one_of(values, kind=FIXED_ITEMS), receiver
    if name in _ONE_ITEM:
        return one_of(values), receiver
    if name in _COUNTS and not args:
        return number(receiver), receiver
    if name in _PREDICATES:
        return truth(values), receiver
    if name in _COLLECTION_READS | _CLOSURE_RESULTS:
        return None, receiver
    return None, released(receiver, *args)


def _item(receiver, name, args):
    changed = _changed_text(receiver, name, args)
    if changed is not None:
        return changed
    result = _item_result(receiver, name, args)
    if result is None and name not in TEXT_READS | _CLOSURE_RESULTS:
        return None, released(receiver, *args)
    return result, receiver


def _item_result(receiver, name, args):
    if name in {"as_str", "to_string"} and not args:
        return replace(receiver, kind=STRING)
    if name in _SAME_ITEM:
        return receiver
    if name in _ONE_ITEM | _SAME_COLLECTION:
        return one_of((receiver, *args))
    if name in _COUNTS and not args:
        return number(receiver)
    if name in _PREDICATES:
        return truth((receiver, *args))
    return _item_or(receiver, name, args[0]) if len(args) == 1 else None


def _item_or(receiver, name, other):
    if name in {"ok_or", "ok_or_else"}:
        return _with_error(receiver, other, _CHECKED_FIXED)
    if name != "unwrap_or":
        return None
    result = merged((receiver, other))
    return replace(result, kind=FIXED) if fixed(other) else result


def _with_error(receiver, error, kind):
    """A ``Result`` whose success is ``receiver``. The sources of the error
    stay, for a pattern that takes the error out."""
    sources = receiver.sources | error.sources | error.return_sources
    return replace(receiver, kind=kind, sources=sources, literal=None)


def _checked_item(receiver, name, args):
    if name in {"unwrap", "expect", "unwrap_or_default", "ok"}:
        return unwrap(receiver), receiver
    if name == "map_err" and len(args) == 1:
        return _with_error(receiver, args[0], _CHECKED_FIXED), receiver
    if name == "unwrap_or" and len(args) == 1:
        return merged((unwrap(receiver), args[0])), receiver
    return _opaque((released(receiver), *args), name), receiver


def _number(receiver, name, args):
    if name == "to_string" and not args:
        return replace(receiver, kind=NUMBER_TEXT), receiver
    if name in _SAME_NUMBER_TYPE:
        return number(joined((receiver, *args))), receiver
    if name in _CHECKED_NUMBER:
        return number(joined((receiver, *args)), "option_"), receiver
    return None


def _wrapped_number(receiver, name, args):
    if name in {"unwrap", "expect", "unwrap_or_default"}:
        return unwrap(receiver), receiver
    if name in {"unwrap_or", "unwrap_or_else"} and len(args) == 1:
        return number(joined((receiver, *args))), receiver
    if name == "ok" and not args:
        return number(receiver, "option_"), receiver
    if name in {"map_err", "ok_or", "ok_or_else"} and len(args) == 1:
        return _with_error(receiver, args[0], "result_" + NUMBER), receiver
    if name == "filter":
        return receiver, receiver
    return None


def _wrapped_text(receiver, name, args):
    """Request text inside ``Option`` or ``Result``."""
    if not args:
        if name in {"unwrap", "expect", "unwrap_or_default"}:
            return unwrap(receiver), receiver
        if name in {"as_deref", "as_ref", "clone", "cloned", "ok"}:
            return replace(receiver, kind="option_" + REQUEST_TEXT), receiver
    if len(args) != 1:
        return None
    if name in {"unwrap_or", "unwrap_or_else"}:
        other = Value(sources=args[0].sources | args[0].return_sources)
        text = joined((unwrap(receiver), replace(other, kind=REQUEST_TEXT)))
        return text, receiver
    if name in {"map_err", "ok_or", "ok_or_else"}:
        return replace(receiver, kind="result_" + REQUEST_TEXT), receiver
    return None


def _wrapped_path(receiver, name, args):
    """A file path inside ``Option`` or ``Result``."""
    if name == "ok" and not args:
        return replace(receiver, kind="option_path"), receiver
    if name in {"map_err", "ok_or", "ok_or_else"} and len(args) == 1:
        return replace(receiver, kind="result_path"), receiver
    return None


def _opaque(values, name):
    """Everything a method this module does not know can return."""
    if name in _CLOSURE_RESULTS:
        values += tuple(
            Value(sources=value.return_sources)
            for value in values[1:]
            if value.return_sources
        )
    return replace(
        computed(joined(values), values),
        kind=None,
        api=None,
        literal=None,
        items=(),
        canonical=False,
        contained=False,
    )


def _family(receiver):
    if fixed_collection(receiver):
        return _collection
    if receiver.items:
        return None
    if receiver.kind in _TEXT_KINDS | {EMPTY_TEXT}:
        return _text
    return {
        FIXED: _item,
        _CHECKED_FIXED: _checked_item,
        NUMBER: _number,
        **dict.fromkeys(_WRAPPED_NUMBERS, _wrapped_number),
        **dict.fromkeys(WRAPPED_PATHS, _wrapped_path),
        **dict.fromkeys(_WRAPPED_TEXT, _wrapped_text),
    }.get(receiver.kind)


def _tracked(receiver):
    if receiver.kind is None:
        return inert(receiver)
    return receiver.kind in _MODELLED or fixed_collection(receiver)


def call(receiver, name, args):
    """(result or None, receiver afterwards), or None without any facts."""
    family = _family(receiver)
    outcome = family(receiver, name, args) if family is not None else None
    if outcome is None and not _tracked(receiver):
        return None
    result, after = outcome if outcome is not None else (None, receiver)
    if result is None and _tracked(receiver):
        result = _opaque((receiver, *args), name)
    return result, after
