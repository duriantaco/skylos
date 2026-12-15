"""Objects with a ``write`` method that stay on this machine: the standard
streams of the process, files opened for writing, and loggers."""

from __future__ import annotations

from .js_module_names import JsModuleNames, unwrap

_STANDARD_STREAMS = frozenset({"stdout", "stderr"})
_PROCESS_MODULES = frozenset({"process", "node:process"})
_LOCAL_FACTORIES = {
    "fs": "createWriteStream",
    "node:fs": "createWriteStream",
    "fs-extra": "createWriteStream",
    "graceful-fs": "createWriteStream",
    "winston": "createLogger",
    "bunyan": "createLogger",
    "pino": "*",
}


def writes_to_local_output(receiver, names: JsModuleNames) -> bool:
    """``receiver`` can only be one of those objects. A name that is assigned
    again, or that the file does not explain, may be a response."""
    receiver = unwrap(receiver)
    if receiver is None:
        return False
    if receiver.type == "identifier":
        member = names.module_member(receiver)
        if member is not None:
            return member[0] in _PROCESS_MODULES and member[1] in _STANDARD_STREAMS
        value = unwrap(names.bound_value(receiver))
        return value is not None and _is_local_output(value, names)
    return _is_local_output(receiver, names)


def _is_local_output(node, names: JsModuleNames) -> bool:
    if node.type == "member_expression":
        owner = unwrap(node.child_by_field_name("object"))
        return (
            names.text(node.child_by_field_name("property")) in _STANDARD_STREAMS
            and owner.type == "identifier"
            and _is_process(owner, names)
        )
    if node.type != "call_expression":
        return False
    made_by = names.invoked_member(node.child_by_field_name("function"))
    return made_by is not None and _LOCAL_FACTORIES.get(made_by[0]) == made_by[1]


def _is_process(owner, names: JsModuleNames) -> bool:
    return names.module_object(owner, _PROCESS_MODULES) or (
        names.text(owner) == "process"
        and names.is_global_at(owner, allow_member_writes=True)
    )
