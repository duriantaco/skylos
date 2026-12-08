"""Syntax evidence that affects the set of files loaded by a Rust module."""

_COMMENTS = {"line_comment", "block_comment"}
_OUTER_ATTRIBUTE_NODES = _COMMENTS | {"attribute_item"}
_CFG_ATTR = b"cfg_attr"
_PATH = b"path"
_MOD_ITEM = "mod_item"


def _conditional_attributes(tokens):
    if len(tokens) != 2 or tokens[0].text != _CFG_ATTR or tokens[1].type != "token_tree":
        return ()
    groups = [[]]
    for child in tokens[1].children[1:-1]:
        if child.type == ",":
            groups.append([])
        else:
            groups[-1].append(child)
    return groups[1:]


def attribute_may_apply(nodes, name, *, assignment=False):
    """Find the named attribute directly or after a cfg_attr predicate."""
    pending = [nodes]
    expected_size = 3 if assignment else 1
    while pending:
        tokens = [node for node in pending.pop() if node.type not in _COMMENTS]
        if len(tokens) == expected_size and tokens[0].text == name:
            if not assignment or tokens[1].type == "=":
                return True
        pending.extend(_conditional_attributes(tokens))
    return False


def _outer_attributes(node):
    sibling = node.prev_named_sibling
    while sibling is not None and sibling.type in _OUTER_ATTRIBUTE_NODES:
        yield from (attr for attr in sibling.named_children if attr.type == "attribute")
        sibling = sibling.prev_named_sibling


def _changes_unmodeled_path(attribute, inline):
    parts = [child for child in attribute.children if child.type not in _COMMENTS]
    if not parts:
        return False
    name = parts[0].text
    if inline and name == _PATH:
        return True
    return name == _CFG_ATTR and attribute_may_apply(parts, _PATH, assignment=True)


def _in_module_scope(node):
    parent = node.parent
    return parent.type == "source_file" or (
        parent.type == "declaration_list" and parent.parent.type == _MOD_ITEM
    )


def has_unmodeled_module_path(node):
    """Whether a module can load a file outside the modeled module tree."""
    if node.type != _MOD_ITEM:
        return False
    inline = node.child_by_field_name("body") is not None
    if not inline and not _in_module_scope(node):
        return True
    return any(_changes_unmodeled_path(attr, inline) for attr in _outer_attributes(node))
