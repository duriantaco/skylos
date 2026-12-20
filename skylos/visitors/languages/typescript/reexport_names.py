"""Shared export-name identity for ECMAScript re-export demand."""

MAX_EXPORT_DEMAND_ITEMS = 100_000
ALL_EXPORTS = "*"
STAR_EXPORTS = "**star**"


def definition_exported_names(definition) -> set[str]:
    exported = getattr(definition, "exported_names", None)
    if exported:
        return set(exported)
    if "default_export" in definition.confidence_factors:
        return {"default"}
    return {definition.simple_name}


def is_namespace_member_def(definition) -> bool:
    return (
        not definition.is_exported
        and definition.type in {"function", "class"}
        and not getattr(definition, "is_private_member", False)
        and not definition.simple_name.startswith("#")
        and "." in definition.name
    )


_MAX_NAMESPACE_PREFIX_DEPTH = 32


def build_namespace_member_index(ns_members):
    """Pre-index namespace member names by ``(file, prefix)`` in O(N) time."""
    index = {}
    for file, members in ns_members.items():
        if not members:
            continue
        by_prefix = {}
        for member in members:
            parts = member.name.split(".")
            prefix = parts[0]
            by_prefix.setdefault(prefix, []).append(member.name)
            for segment in parts[1:-1][:_MAX_NAMESPACE_PREFIX_DEPTH]:
                prefix = f"{prefix}.{segment}"
                by_prefix.setdefault(prefix, []).append(member.name)
        index[file] = {key: tuple(values) for key, values in by_prefix.items()}
    return index


def consume_namespace_members(
    file, prefix, ns_members, consumed, *, ns_index=None, expanded_prefixes=None
):
    if expanded_prefixes is not None:
        marker = (file, prefix)
        if marker in expanded_prefixes:
            return
        expanded_prefixes.add(marker)
    if ns_index is not None:
        file_index = ns_index.get(file)
        if file_index:
            matched = file_index.get(prefix)
            if matched:
                consumed[file].update(matched)
        return
    prefix_dot = f"{prefix}."
    for member in ns_members.get(file, ()):
        if member.name.startswith(prefix_dot):
            consumed[file].add(member.name)


def consume_namespace_path(
    file, root_name, tail, ns_members, consumed, *, ns_index=None, expanded_prefixes=None
):
    if not tail:
        return
    if ns_index is not None:
        if file not in ns_index:
            return
    elif file not in ns_members:
        return
    if tail[0] == ALL_EXPORTS:
        consume_namespace_members(
            file,
            root_name,
            ns_members,
            consumed,
            ns_index=ns_index,
            expanded_prefixes=expanded_prefixes,
        )
        return
    qualified = root_name
    for part in tail:
        if part == ALL_EXPORTS:
            consume_namespace_members(
                file,
                qualified,
                ns_members,
                consumed,
                ns_index=ns_index,
                expanded_prefixes=expanded_prefixes,
            )
            return
        qualified = f"{qualified}.{part}"
        consumed[file].add(qualified)
    consume_namespace_members(
        file,
        qualified,
        ns_members,
        consumed,
        ns_index=ns_index,
        expanded_prefixes=expanded_prefixes,
    )


def _is_valid_export_part(part: str) -> bool:
    if part == "*":
        return True
    if not part or part[0] in {"\u200c", "\u200d"}:
        return False
    return (
        part.replace("$", "_")
        .replace("\u200c", "_")
        .replace("\u200d", "_")
        .isidentifier()
    )


def known_export_name(name):
    if not isinstance(name, str) or not name or "\\" in name:
        return False
    if name == "*":
        return True
    parts = name.split(" as ")
    return len(parts) <= 2 and all(_is_valid_export_part(part) for part in parts)
