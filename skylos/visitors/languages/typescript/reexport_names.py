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


def consume_namespace_members(file, prefix, ns_members, consumed):
    prefix_dot = f"{prefix}."
    for member in ns_members.get(file, ()):
        if member.name.startswith(prefix_dot):
            consumed[file].add(member.name)


def consume_namespace_path(file, root_name, tail, ns_members, consumed):
    if not tail or file not in ns_members:
        return
    if tail[0] == ALL_EXPORTS:
        consume_namespace_members(file, root_name, ns_members, consumed)
        return
    qualified = root_name
    for part in tail:
        if part == ALL_EXPORTS:
            consume_namespace_members(file, qualified, ns_members, consumed)
            return
        qualified = f"{qualified}.{part}"
        consumed[file].add(qualified)
    consume_namespace_members(file, qualified, ns_members, consumed)


def known_export_name(name):
    if not isinstance(name, str) or not name or "\\" in name:
        return False
    if name == "*":
        return True
    parts = name.split(" as ")
    return len(parts) <= 2 and all(part == "*" or part.isidentifier() for part in parts)
