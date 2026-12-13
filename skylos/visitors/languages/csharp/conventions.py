"""Members that reflection, generated code, the compiler or ASP.NET Core calls.

No C# code refers to them: ``foreach`` finds ``GetEnumerator()``, and
``UseMiddleware<T>()`` finds ``InvokeAsync(HttpContext, ...)``. A member counts
only with the parameters that the caller looks for.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

_ATTRIBUTE_RE = re.compile(r"^(?:\[[^\]]*\]\s*)+")
_WITHOUT_PARAMETERS = frozenset(
    {"GetAwaiter", "GetEnumerator", "GetPinnableReference", "MoveNext", "MoveNextAsync"}
)
_MIDDLEWARE_METHODS = frozenset({"Invoke", "InvokeAsync"})
_STARTUP_PARAMETERS = frozenset({"IApplicationBuilder", "IServiceCollection"})
_SHOULD_SERIALIZE = "ShouldSerialize"
_REFLECTED_MEMBERS_RE = re.compile(
    r"\btypeof\s*\(\s*(?:[A-Za-z_]\w*\s*\.\s*)*(?P<name>[A-Za-z_]\w*)\s*\)\s*"
    r"(?:\.\s*GetTypeInfo\s*\(\s*\)\s*)?\.\s*"
    r"(?:GetMethods|GetRuntimeMethods|GetMembers|GetDeclaredMethods|"
    r"DeclaredMethods|DeclaredMembers)\b"
)


def mark_reflected_members(masked: str, methods: Iterable) -> None:
    reflected = {
        match.group("name") for match in _REFLECTED_MEMBERS_RE.finditer(masked)
    }
    if not reflected:
        return
    for method in methods:
        owner = method.name.rpartition(".")[0].rsplit(".", 1)[-1]
        if owner in reflected:
            method.references = max(1, method.references)


def mark_conventional_members(masked: str, types: Iterable, methods: Iterable) -> None:
    ref_structs = {item.name for item in types if item.csharp_type_kind == "ref"}
    for method in methods:
        if method.csharp_signature is None:
            continue
        owner = method.name.rpartition(".")[0]
        params = _parameters(method.csharp_signature)
        if (
            _called_by_compiler(method, params, owner in ref_structs)
            or _called_by_aspnet(method, params, owner.rpartition(".")[2])
            or _called_by_serializer(method, params, masked)
            or _called_by_generated_code(method, masked)
        ):
            method.csharp_called_by_convention = True
            method.references = max(1, method.references)


def _parameters(signature: str) -> list[str]:
    """Each parameter as ``HttpContext context``, without its attributes."""
    depth = 0
    parts = [""]
    for char in signature:
        depth += (char in "<([") - (char in ">)]")
        if char == "," and depth == 0:
            parts.append("")
        else:
            parts[-1] += char
    return [_ATTRIBUTE_RE.sub("", part.strip()) for part in parts if part.strip()]


def _type_of(parameter: str) -> str:
    declared = parameter.partition("=")[0].strip()
    return declared.rpartition(" ")[0].rpartition(".")[2]


def _called_by_compiler(method, params: list[str], in_ref_struct: bool) -> bool:
    name = method.simple_name
    own = params[1:] if method.csharp_is_extension else params
    if name == "GetAsyncEnumerator":
        return {_type_of(param) for param in own} <= {"CancellationToken"}
    if name == "Deconstruct":
        return len(own) > 1 and all(param.startswith("out ") for param in own)
    found = name in _WITHOUT_PARAMETERS or (name == "Dispose" and in_ref_struct)
    return found and not own


def _called_by_aspnet(method, params: list[str], owner: str) -> bool:
    name = method.simple_name
    if "public" not in method.csharp_modifiers or not params:
        return False
    first = _type_of(params[0])
    if first == "HttpContext":
        is_static = "static" in method.csharp_modifiers
        return name in ({"BindAsync"} if is_static else _MIDDLEWARE_METHODS)
    if not owner.startswith("Startup") or not name.startswith("Configure"):
        return False
    return name.endswith("Container") or bool(
        _STARTUP_PARAMETERS & {_type_of(param) for param in params}
    )


def _called_by_generated_code(method, masked: str) -> bool:
    """``partial void OnNameChanged(string value) { }`` without the declaration
    it implements: a generator wrote that one, next to the call."""
    if "partial" not in method.csharp_modifiers:
        return False
    declaration = rf"\bpartial\s[^;{{}}()=]*\b{method.simple_name}\s*\([^()]*\)\s*;"
    return re.search(declaration, masked) is None


def _called_by_serializer(method, params: list[str], masked: str) -> bool:
    """``bool ShouldSerializeId()`` beside a property or field ``Id``."""
    name = method.simple_name.removeprefix(_SHOULD_SERIALIZE)
    if params or name == method.simple_name or not name:
        return False
    return bool(re.search(rf"\w[>\]?]*\s+{name}\s*(?:\{{|;|=)", masked))
