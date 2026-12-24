"""Adapt the graph's Go syntax walker to the change map's symbol and call records."""

from __future__ import annotations

from pathlib import Path, PurePosixPath

from skylos.changemap.languages import GO_PREFIX
from skylos.changemap.symbols import ParsedFile, Symbol
from skylos.core.go_modules import go_package_path
from skylos.graph.other_languages import (
    ANY,
    SKIP,
    _GoWalker,
    _grammar,
    _parser,
)


def package_path(root: Path, folder: PurePosixPath) -> str:
    """Use Go import paths for cross-package calls, and local scope without go.mod."""
    package = go_package_path(root, folder)
    if package:
        return GO_PREFIX + package
    return GO_PREFIX + ("./" + str(folder) if folder.parts else "<root>")


def _parameters(bounds: tuple[int, int]) -> tuple:
    minimum, maximum = bounds
    params = [("positional", str(index), False) for index in range(minimum)]
    if maximum == ANY:
        params.append(("varargs", "...", True))
    return tuple(params)


def _unknown_arity(node, count: int) -> bool:
    if count == ANY:
        return True
    if count != 1:
        return False
    # A single call in argument position can supply multiple return values.
    arguments = node.child_by_field_name("arguments")
    return any(
        child.type in ("call_expression", "parenthesized_expression")
        for child in arguments.named_children
    )


class _MapWalker(_GoWalker):
    def setup(self) -> None:
        super().setup()
        self.parsed = ParsedFile(
            module=self.module, symbols={}, graph={}, nodes={}, language="go"
        )

    def on_package(self, node, ctx):
        super().on_package(node, ctx)
        if self.path.endswith("_test.go") and self.package_name.endswith("_test"):
            self.module += "#test"
            self.parsed.module = self.module
        return SKIP

    def on_type(self, node, ctx):
        if ctx.owner is not None:
            return SKIP
        return super().on_type(node, ctx)

    def add(self, node, kind, qual_parts, ctx, *, args=(0, 0), **kwargs) -> str:
        qual = ".".join(qual_parts)
        self.counts[qual] += 1
        if self.counts[qual] > 1:
            qual = f"{qual}~{self.counts[qual]}"
        start = node.start_point[0] + 1
        end = node.end_point[0] + 1
        symbol = Symbol(
            qual=qual,
            full_name=f"{self.module}.{qual}",
            kind=kind,
            start=start,
            end=end,
            signature=self.signature(node),
            decorators=[],
            node=None,
            owned_lines=set(range(start, end + 1)),
            params=_parameters(args),
            cached_shape=self.text(node),
        )
        self.parsed.symbols[qual] = symbol
        self.parsed.graph[symbol.full_name] = symbol.calls
        return symbol.full_name

    def _receiver_type(self, ref: list) -> str | None:
        if ref[0] == "name":
            return f"{self.module}.{ref[1]}"
        if ref[0] == "pkg" and ref[1] in self.aliases:
            return f"{GO_PREFIX}{self.aliases[ref[1]]}.{ref[2]}"
        return None

    def _target_scope(self, qualifier: list, ctx) -> str | None:
        form = qualifier[0]
        if form == "bare":
            return self.module
        if form == "import":
            return GO_PREFIX + qualifier[1]
        if form == "self":
            return f"{self.module}.{ctx.type_qual}"
        if form == "var":
            return self._receiver_type(qualifier[1])
        return None

    def on_call(self, node, ctx):
        before = len(self.refs)
        super().on_call(node, ctx)
        if len(self.refs) == before:
            return
        owner, _, name, qualifier, count = self.refs.pop()
        line = node.start_point[0] + 1
        scope = self._target_scope(qualifier, ctx)
        if not scope:
            self.parsed.unresolved.setdefault(owner, []).append((name, line))
            return
        target = f"{scope}.{name}"
        self.parsed.graph[owner].add(target)
        self.parsed.call_sites.setdefault(owner, {}).setdefault(target, line)
        shapes = self.parsed.call_shapes.setdefault(owner, {})
        shapes.setdefault(target, []).append((count, _unknown_arity(node, count)))

    def on_literal(self, node, ctx):
        if ctx.owner is None:
            return
        target = self._receiver_type(self.type_ref(node.child_by_field_name("type")))
        if target:
            self.parsed.graph[ctx.owner].add(target)
            self.parsed.call_sites.setdefault(ctx.owner, {}).setdefault(
                target, node.start_point[0] + 1
            )


def parse_go_source(module: str, path: str, source: str) -> ParsedFile | None:
    grammar = _grammar("go")
    if grammar is None:
        return None
    walker = _MapWalker(path, module, source, grammar[1])
    try:
        tree = _parser("go").parse(walker.data)
        if tree.root_node.has_error:
            return None
        walker.walk(tree.root_node)
    except (RecursionError, RuntimeError, ValueError):
        return None
    return walker.parsed if walker.package_name else None
