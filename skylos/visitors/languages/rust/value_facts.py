"""What a Rust value can contain, shared by every rule that uses one.

A proof never removes the sources of a value. It adds rules to ``cleared``, so a
change this analysis cannot follow only has to drop that set to get back the
answer the value had before the proof.
"""

from __future__ import annotations

from dataclasses import replace

from ._security_bindings import (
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
    string_kind,
    unwrap,
)
from .request_patterns import SIZE
from .tls import BOOLEAN, PARAMETER
from .web_model import ends_host, fixes_host, fixes_relative_origin

_HOST_RULES = frozenset({"SKY-D216", "SKY-D230"})
# Digits cannot leave a quoted string, a path segment or a shell word. They can
# still be a host: ``http://2130706433/`` is ``http://127.0.0.1/``.
NUMBER_RULES = frozenset({"SKY-D211", "SKY-D212", "SKY-D215", "SKY-D228"})
INJECTION_RULES = NUMBER_RULES | _HOST_RULES
_FIXED_KINDS = frozenset({FIXED, FIXED_ITEMS})
_NUMBER_KINDS = frozenset({NUMBER, NUMBER_TEXT})
# The type of these variables holds numbers, whatever code writes to them.
_NUMBER_TYPES = frozenset({NUMBER, "option_" + NUMBER, "result_" + NUMBER})
WRAPPED_PATHS = frozenset({"option_path", "result_path"})
# Kinds that keep their meaning when a pattern takes the value apart.
_PATTERN_KINDS = (
    _FIXED_KINDS
    | _NUMBER_KINDS
    | _NUMBER_TYPES
    | {REQUEST_TEXT, "option_" + REQUEST_TEXT, "result_" + REQUEST_TEXT}
    | WRAPPED_PATHS
    | {"result_" + FIXED, "path_component"}
)


def matched(value):
    """A value as a pattern sees it."""
    return replace(
        value,
        kind=value.kind if value.kind in _PATTERN_KINDS else None,
        api=None,
        canonical=value.canonical and value.kind in WRAPPED_PATHS,
        contained=False,
    )


def pattern_part(value, variant):
    """What ``Some(..)``, ``Ok(..)`` or ``Err(..)`` takes out of a value."""
    if variant in {"Some", "Ok"} and value.kind in _PATTERN_KINDS:
        return unwrap(value)
    if variant == "Err":
        return released(replace(value, kind=None))
    return value


def inert(value):
    """No part of this value lets its sources choose text."""
    return INJECTION_RULES <= value.cleared


def fixed(value):
    """This value, or everything in this collection, is part of the program."""
    if value.sources and not inert(value):
        return False
    if value.kind in _FIXED_KINDS:
        return True
    if value.items:
        return False
    if value.kind == STRING:
        return value.literal is not None
    return value.kind == NUMBER and not value.sources


def fixed_collection(value):
    return value.kind == FIXED_ITEMS and fixed(value)


def one_of(values, *, kind=FIXED):
    """One of some fixed values; ``values`` only decide which one."""
    return Value(
        kind=kind, sources=joined(values).sources, cleared=INJECTION_RULES
    )


def truth(values):
    return one_of(values, kind=None)


def allowed(value):
    """``value`` after a check that it equals a constant of the program."""
    kind = STRING if value.kind in {None, REQUEST_TEXT, REMOTE_TEXT} else value.kind
    return replace(
        value, kind=kind, literal=None, host=None, cleared=INJECTION_RULES
    )


def proven(value):
    return (
        value.kind in _FIXED_KINDS | _NUMBER_KINDS | {STRING}
        or inert(value)
        or fixed(value)
    )


def released(value, *others):
    """``value`` after code outside this model could have changed it."""
    sources = value.sources.union(*(other.sources for other in others))
    if value.kind in _NUMBER_TYPES:
        return replace(value, sources=sources)
    cleared = frozenset() if "SKY-D211" in value.cleared else value.cleared
    return replace(
        value,
        sources=sources,
        kind=None,
        literal=None,
        host=None,
        items=(),
        cleared=cleared,
    )


def number(value, prefix=""):
    cleared = value.cleared | NUMBER_RULES
    if value.kind in {SIZE, BOOLEAN, PARAMETER}:
        return replace(value, cleared=cleared)
    return Value(kind=prefix + NUMBER, sources=value.sources, cleared=cleared)


def is_number(value):
    return value.kind in _NUMBER_KINDS


def computed(result, values):
    """The result of code this analysis cannot see. A number its caller chose
    can select any character (``char::from_u32``), so it proves nothing here.
    An unmodelled operation on HTML-escaped text can also reintroduce markup.
    SQL is the exception: D211 only reports text that arrived unaltered."""
    revoked = set()
    if any("SKY-D211" in value.cleared and not inert(value) for value in values):
        revoked |= NUMBER_RULES - {"SKY-D211"}
    if any("SKY-D228" in value.cleared and not inert(value) for value in values):
        revoked.add("SKY-D228")
    if revoked:
        return replace(result, cleared=result.cleared - revoked)
    return result


def leading_text(parts):
    """The text a format string is known to start with."""
    known = []
    for text, value in parts:
        known.append(text)
        if value.literal is None or value.kind != STRING:
            break
        known.append(value.literal)
    return "".join(known)


def lone_number(parts, tail):
    """A format string with no text of its own around one number."""
    return len(parts) == 1 and not parts[0][0] and not tail and is_number(parts[0][1])


def url_authority(value):
    """The part of a URL value that can choose its host."""
    part = value.host if value.host is not None else value
    if is_number(part):
        return replace(part, cleared=part.cleared | _HOST_RULES)
    return part


def inserted_host(parts, tail):
    """The inserted values of a format string that can choose a URL's host, or
    None when its text never leaves the host."""
    texts = [text for text, _value in parts[1:]] + [tail]
    for count, text in enumerate(texts, start=1):
        if ends_host(text):
            host = joined([value for _text, value in parts[:count]])
            # After ``http://`` a number is an address, not just digits.
            return replace(host, kind=None) if parts[0][0] or count > 1 else host
    return None


def _leading_host(text, added):
    if text.host is not None:
        return text.host
    if text.literal is not None:
        settled = fixes_host(text.literal) or fixes_relative_origin(text.literal)
        return UNKNOWN if settled else None
    following = added[0].literal if added else None
    return text if following and ends_host(following) else None


def appended(text, added):
    """``text`` followed by every string of ``added``."""
    values = (text, *added)
    literals = [value.literal for value in values]
    return replace(
        joined(values),
        kind=string_kind(values),
        api=None,
        literal=None if None in literals else "".join(literals),
        host=_leading_host(text, added),
        items=(),
        canonical=False,
        contained=False,
    )


def joined_path(base, added):
    """The literal of ``base.join(added)``, or None."""
    if added.literal is None or added.literal.startswith("/"):
        return added.literal
    return None if base.literal is None else f"{base.literal}/{added.literal}"


def literal_folder(value):
    """A folder the program names in full. A canonical path that starts with it
    has no ``..`` or link left to leave it; ``/`` contains every path."""
    if value.sources or value.literal is None or value.kind not in {"path", STRING}:
        return False
    parts = value.literal.split("/")
    return "\\" not in value.literal and any(part not in {"", "."} for part in parts)


def spliced(text, added):
    """``text`` with other strings inserted at any position."""
    return replace(appended(text, added), literal=None, host=None)
