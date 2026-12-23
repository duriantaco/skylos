"""Feature removal for Go: a deleted test whose subject the change removed.

Go resolves names per package, so a test that uses a function, type, method,
field, variable or constant its package no longer declares cannot compile.
This module finds such names for a deleted test. It reads declarations with
the tree-sitter Go grammar and needs no build.

* A plain name belongs to the package in the test's own directory, and
  ``pkg.Name`` to the local package that the file imports (through the
  ``go.mod`` files of the repository). Names the test declares itself do not
  count.
* For ``value.Name`` the module works out which local types the value can
  have from where it comes from: ``value := New()``, a parameter, a range, a
  field. Every one of them that had the member must have lost it.
  ``wg.Add(1)`` on a ``sync.WaitGroup`` leads to no local type.
* Helpers of the package's test files are followed when the change deleted
  them too. A helper that is still there compiles without the removed name.

A name is not removed while any file of its package still declares it, which
covers files with build constraints. A declaration that was added elsewhere
with the same name or a similar body was moved or renamed: the code is still
there and the test should have followed it.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Iterable, Iterator

from skylos.done.feature_removal import similar_bodies
from skylos.done.go_inventory import _body_tokens, _text
from skylos.done.go_names import MemberUse, Origin, Use, references, result_origins
from skylos.done.go_packages import (
    Declaration,
    GoFile,
    GoPackages,
    GoType,
    Name,
    embedded_types,
    is_go_source_file,
)
from skylos.done.inventory import TestItem

# A shorter declaration (a field, a constant) was renamed when the rest of it
# is the same. A longer one only has to be similar.
_MIN_RENAME_TOKENS = 8
# ``value.Name``: the selected member and the possible receiver types.
_Member = tuple[str, set[GoType]]


class GoFeatureRemoval:
    """Whether the change removed what a deleted Go test uses."""

    def __init__(
        self,
        changed,
        base_text: Callable[[str], str | None],
        head_text: Callable[[str], str | None],
        base_paths: Iterable[str],
        head_paths: Iterable[str],
    ) -> None:
        self._changed = [
            item
            for item in changed
            if is_go_source_file(item.base_path or "")
            or is_go_source_file(item.head_path or "")
        ]
        touched = {
            path for item in changed for path in (item.base_path, item.path) if path
        }
        # An unchanged file is the same at the base.
        self._base = GoPackages(
            lambda path: base_text(path) if path in touched else head_text(path),
            base_paths,
        )
        self._head = GoPackages(head_text, head_paths)
        self._removed: dict[Name, bool] = {}
        self._added: list[tuple[Declaration, list[str]]] | None = None
        self._result_types: dict[Declaration, set[GoType]] = {}

    def reason(self, test: TestItem) -> str | None:
        """``uses Mux.Handle, which the change removed``, or None."""
        file = self._base.file(test.path) if self._changed else None
        if file is None:
            return None
        function = _test_declaration(file, test)
        if function is None:
            return None
        names, members = self._uses(function)
        for name in sorted(names):
            if self._is_removed(name):
                return f"uses {self._label(name, file)}, which the change removed"
        for member, types in sorted(members, key=lambda use: use[0]):
            owner = self._lost_member(member, types)
            if owner is not None:
                shown = f"{self._label(owner, file)}.{member}"
                return f"uses {shown}, which the change removed"
        return None

    def _label(self, name: Name, file: GoFile) -> str:
        directory, shown = name
        if directory == file.directory:
            return shown
        return f"{self._base.package(directory)}.{shown}"

    # -- what the test uses ------------------------------------------------

    def _uses(self, function: Declaration) -> tuple[set[Name], list[_Member]]:
        """Local package-level names, and members of values."""
        names: set[Name] = set()
        members: list[_Member] = []
        queue, seen = [function], set()
        while queue:
            item = queue.pop()
            if item in seen:
                continue
            seen.add(item)
            for use in self._references(item):
                if isinstance(use, MemberUse):
                    types = self._types(item.file, use.origins)
                    members.append((use.name, types))
                    queue.extend(self._deleted_methods(types, use.name))
                    continue
                helpers = self._helpers(item.file, use)
                if not helpers:
                    names |= self._resolve(item.file, use)
                elif not self._head.test_helpers(
                    item.file.directory, item.file.package, use.name
                ):
                    queue.extend(helpers)
        return names, members

    def _references(self, item: Declaration) -> Iterator[Use | MemberUse]:
        for use in dict.fromkeys(references(item.node)):
            if isinstance(use, Use) and self._is_variable(item.file, use):
                origin = Origin(Use(use.qualifier))
                yield MemberUse(use.name, frozenset({origin}))
            else:
                yield use

    def _deleted_methods(self, types: set[GoType], name: str) -> list[Declaration]:
        """Using a helper type only reaches the methods the test selects."""
        if len(types) != 1:
            return []
        owner = next(iter(types))
        if owner[1] is None or self._providers(self._head, owner, name):
            return []
        return [
            item
            for item in self._providers(self._base, owner, name)
            if item.node.type == "method_declaration" and item.owner == owner[2]
        ]

    def _is_variable(self, file: GoFile, use: Use) -> bool:
        """``x`` in ``x.Name`` is a variable of the package, not an import."""
        if use.qualifier is None:
            return False
        variable = Use(use.qualifier)
        return bool(
            self._helpers(file, variable)
            or self._base.declared((file.directory, use.qualifier))
        )

    def _helpers(self, file: GoFile, use: Use) -> list[Declaration]:
        if use.qualifier is not None:
            return []
        return [
            item
            for item in self._base.test_helpers(file.directory, file.package, use.name)
            if item.owner is None
        ]

    def _resolve(self, file: GoFile, use: Use) -> set[Name]:
        """The local packages a name can belong to."""
        found = set()
        for alias, import_path in file.imports:
            if use.qualifier is None and alias != ".":
                continue
            directory = self._base.local_package(import_path)
            if directory is None:
                continue
            shown = alias or self._base.package(directory)
            if use.qualifier is None or use.qualifier == shown:
                found.add((directory, use.name))
        external_test = file.package.endswith("_test")
        if use.qualifier is None and not external_test:
            found.add((file.directory, use.name))
        return found

    # -- the types a value can have ------------------------------------------

    def _types(self, file: GoFile, origins: Iterable[Origin]) -> set[GoType]:
        found: set[GoType] = set()
        for origin in origins:
            root, path = origin.root, origin.path
            if self._is_variable(file, root):
                root, path = Use(root.qualifier), (root.name, *path)
            types = self._named_types(file, root)
            for member in path:
                types = {
                    result
                    for owner in types
                    for item in self._providers(self._base, owner, member)
                    for result in self._declared_types(item)
                }
            found |= types
        return found

    def _named_types(self, file: GoFile, use: Use) -> set[GoType]:
        """The type a name stands for, or the types of its value or result."""
        helpers = self._helpers(file, use)
        if helpers:
            place = [((file.directory, file.package, use.name), helpers)]
        else:
            place = [
                ((directory, None, name), self._base.declared((directory, name)))
                for directory, name in self._resolve(file, use)
            ]
        found: set[GoType] = set()
        for named, declared in place:
            for item in declared:
                if item.node.type in {"type_spec", "type_alias"}:
                    found.add(named)
                # ``type Items []Item`` also leads to its elements.
                if not _has_members(item):
                    found |= self._declared_types(item)
        return found

    def _declared_types(self, item: Declaration) -> set[GoType]:
        if item not in self._result_types:
            self._result_types[item] = set()  # a cycle ends here
            origins = result_origins(item.node)
            self._result_types[item] = self._types(item.file, origins)
        return self._result_types[item]

    def _providers(
        self, side: GoPackages, owner: GoType, member: str
    ) -> list[Declaration]:
        """Declarations of a member on the type, or on local types it embeds."""
        queue, seen = deque([owner]), set()
        while queue:
            current = queue.popleft()
            if current in seen:
                continue
            seen.add(current)
            declared, members = side.type_parts(current)
            found = [item for item in members if item.name == member]
            if found:
                return found
            for item in declared:
                queue.extend(self._embedded(item))
        return []

    def _embedded(self, item: Declaration) -> list[GoType]:
        return [
            (directory, None, name)
            for node in embedded_types(item.node)
            if node.type == "type_identifier"
            for directory, name in self._resolve(item.file, Use(_text(node)))
        ]

    # -- what the change removed --------------------------------------------

    def _is_removed(self, name: Name) -> bool:
        if name not in self._removed:
            declared = self._base.declared(name)
            self._removed[name] = (
                bool(declared)
                and not self._head.declared(name)
                and not self._head.may_hold(*name)
                and not any(self._moved(item) for item in declared)
            )
        return self._removed[name]

    def _lost_member(self, member: str, types: set[GoType]) -> Name | None:
        """The type that lost the member, when every type the value can have
        did. The value may have had any of them."""
        lost = []
        for owner in sorted(types, key=str):
            declared = self._providers(self._base, owner, member)
            if not declared:
                continue
            if owner[1] is not None or not self._is_lost(owner, member, declared):
                return None
            lost.append((owner[0], owner[2]))
        return lost[0] if lost else None

    def _is_lost(self, owner: GoType, member: str, declared: list[Declaration]) -> bool:
        directory, _, name = owner
        if self._providers(self._head, owner, member) or self._head.may_hold(
            directory, member
        ):
            return False
        for item in declared:
            # An embedded type can declare the member, and outlive the owner.
            source = (item.file.directory, item.owner)
            if self._head.declared(source):
                if self._providers(self._head, (source[0], None, source[1]), member):
                    return False
            elif not self._is_removed(source):
                return False  # a renamed type keeps its members
        field = all(item.node.type == "field_declaration" for item in declared)
        if self._head.may_inherit((directory, name), field=field):
            return False
        return not any(self._moved(item) for item in declared)

    def _moved(self, item: Declaration) -> bool:
        """The change added the declaration under another name, on another
        type or in another package."""
        tokens = _declaration_tokens(item)
        for added, other in self._added_declarations():
            same_sort = (added.owner is None) == (item.owner is None)
            if same_sort and _same_name(added.name, item.name):
                return True
            if len(tokens) >= _MIN_RENAME_TOKENS:
                if similar_bodies(tokens, other):
                    return True
            elif tokens == other and _kind(added) == _kind(item):
                return True
        return False

    def _added_declarations(self) -> list[tuple[Declaration, list[str]]]:
        if self._added is None:
            self._added = []
            for item in self._changed:
                head = self._head.file(item.head_path) if item.head_path else None
                if head is None or not is_go_source_file(item.head_path):
                    continue
                self._added += [
                    (declaration, _declaration_tokens(declaration))
                    for declaration in head.declarations
                    if not self._was_declared(declaration)
                ]
        return self._added

    def _was_declared(self, item: Declaration) -> bool:
        directory = item.file.directory
        if item.owner is None:
            declared = self._base.declared((directory, item.name))
            return any(_shape(before) == _shape(item) for before in declared)
        return any(
            member.name == item.name
            for member in self._base.members((directory, item.owner))
        )


def _test_declaration(file: GoFile, test: TestItem) -> Declaration | None:
    return next(
        (
            item
            for item in file.declarations
            if item.owner is None
            and item.name == test.name
            and item.node.start_point[0] + 1 == test.line
        ),
        None,
    )


def _same_name(first: str, second: str) -> bool:
    """The case of the first letter only exports a name or hides it."""
    return first[1:] == second[1:] and first[:1].lower() == second[:1].lower()


def _shape(item: Declaration) -> tuple[str, str | None]:
    """A function, a constant, a struct, an interface: one that became
    another is a new declaration."""
    kind = item.node.child_by_field_name("type")
    return item.node.type, kind.type if kind is not None else None


def _kind(item: Declaration) -> tuple[str | None, str]:
    return item.owner, item.node.type


def _declaration_tokens(item: Declaration) -> list[str]:
    return [token for token in _body_tokens(item.node) if token != item.name]


def _has_members(item: Declaration) -> bool:
    kind = item.node.child_by_field_name("type")
    return kind is not None and kind.type in {"struct_type", "interface_type"}
