from __future__ import annotations

import re
from io import BytesIO, StringIO
from tokenize import detect_encoding

import libcst as cst
from libcst.helpers import get_full_name_for_node
from libcst.metadata import PositionProvider, WhitespaceInclusivePositionProvider

from skylos.core.safe_cache_io import UTF8_BOM


class _CommentOutBlock(cst.CSTTransformer):
    METADATA_DEPENDENCIES = (PositionProvider, WhitespaceInclusivePositionProvider)

    def __init__(self, module_code: str, marker: str = "SKYLOS DEADCODE"):
        # Not splitlines(): it also breaks on form feeds and U+2028, which
        # libcst does not count as line ends.
        self.module_code = re.split(r"\r\n?|\n", module_code)
        self.marker = marker

    def _comment_block(self, start_line, end_line):
        lines = self.module_code[start_line - 1 : end_line]
        out: list[cst.EmptyLine] = []

        out.append(
            cst.EmptyLine(
                comment=cst.Comment(
                    f"# {self.marker} START (lines {start_line}-{end_line})"
                )
            )
        )

        for raw in lines:
            out.append(cst.EmptyLine(comment=cst.Comment("# " + raw)))

        out.append(cst.EmptyLine(comment=cst.Comment(f"# {self.marker} END")))
        return out

    def _source_line_range(self, stmt: cst.SimpleStatementLine | cst.FunctionDef):
        """Lines owned by stmt, from its first decorator to its last body comment."""
        first: cst.CSTNode = stmt
        if isinstance(stmt, cst.FunctionDef) and stmt.decorators:
            first = stmt.decorators[0]
        start = self.get_metadata(PositionProvider, first).start
        end = self.get_metadata(WhitespaceInclusivePositionProvider, stmt).end
        if end.column == 0:
            return start.line, end.line - 1
        return start.line, end.line

    def _replace_statement_with_comment_block(
        self, orig_stmt: cst.SimpleStatementLine | cst.FunctionDef
    ) -> cst.SimpleStatementLine:
        block = self._comment_block(*self._source_line_range(orig_stmt))

        return cst.SimpleStatementLine(
            body=[cst.Pass()],
            leading_lines=[*orig_stmt.leading_lines, *block],
        )


class _CommentOutFunctionAtLine(_CommentOutBlock):
    def __init__(self, func_name, target_line, module_code, marker):
        super().__init__(module_code, marker)
        self.func_name = func_name
        self.target_line = target_line
        self.changed = False

    def _is_target(self, node: cst.CSTNode):
        pos = self.get_metadata(PositionProvider, node, None)
        return bool(pos and pos.start.line == self.target_line)

    def leave_FunctionDef(self, orig: cst.FunctionDef, updated: cst.FunctionDef):
        target = self.func_name.split(".")[-1]
        if self._is_target(orig) and orig.name.value == target:
            self.changed = True
            return self._replace_statement_with_comment_block(orig)
        return updated

    def leave_AsyncFunctionDef(
        self, orig: cst.AsyncFunctionDef, updated: cst.AsyncFunctionDef
    ):
        target = self.func_name.split(".")[-1]
        if self._is_target(orig) and orig.name.value == target:
            self.changed = True
            return self._replace_statement_with_comment_block(orig)
        return updated


class _CommentOutImportAtLine(_CommentOutBlock):
    def __init__(self, target_name, target_line, module_code, marker):
        super().__init__(module_code, marker)
        self.target_name = target_name
        self.target_line = target_line
        self.changed = False

    def _is_target_line(self, node: cst.CSTNode):
        pos = self.get_metadata(PositionProvider, node, None)
        return bool(pos and (pos.start.line <= self.target_line <= pos.end.line))

    def _name_code(self, node: cst.CSTNode):
        code = get_full_name_for_node(node) or ""
        if code:
            return code
        if hasattr(node, "value"):
            v = getattr(node, "value")
            if isinstance(v, str):
                return v
        return ""

    def _render_single_alias_text(self, head, alias: cst.ImportAlias, is_from):
        name_code = self._name_code(alias.name)
        alias_txt = name_code
        if alias.asname:
            alias_txt = f"{alias_txt} as {alias.asname.name.value}"

        if is_from:
            return f"from {head} import {alias_txt}"
        return f"import {alias_txt}"

    def _split_aliases(self, aliases, head, is_from):
        kept = []
        removed_for_comment: list[str] = []

        for alias in list(aliases):
            bound = _bound_name_for_import_alias(alias)

            if (not is_from) and _is_plain_dotted_import(alias):
                match_keys = {bound}
            else:
                name_code = self._name_code(alias.name)
                tail = name_code.split(".")[-1] if name_code else ""
                if tail:
                    match_keys = {bound, tail}
                else:
                    match_keys = {bound}

            if self.target_name in match_keys:
                self.changed = True
                removed_for_comment.append(
                    self._render_single_alias_text(head, alias, is_from)
                )
            else:
                kept.append(alias)

        return kept, removed_for_comment

    def _add_leading_comment_line(
        self, line: cst.SimpleStatementLine, text
    ) -> cst.SimpleStatementLine:
        comment = cst.EmptyLine(comment=cst.Comment(f"# {text}"))
        leading = list(line.leading_lines)
        leading.append(comment)
        return line.with_changes(leading_lines=leading)

    def leave_SimpleStatementLine(
        self, orig: cst.SimpleStatementLine, updated: cst.SimpleStatementLine
    ):
        if not self._is_target_line(orig):
            return updated

        if len(updated.body) != 1:
            return updated

        stmt = updated.body[0]

        if isinstance(stmt, cst.Import):
            kept, removed = self._split_aliases(stmt.names, head="", is_from=False)
            if not removed:
                return updated

            if not kept:
                return self._replace_statement_with_comment_block(orig)

            new_import = _with_names(stmt, kept)
            new_line = updated.with_changes(body=[new_import])

            removed_txt = "; ".join(removed)
            return self._add_leading_comment_line(
                new_line, f"{self.marker}: {removed_txt}"
            )

        if isinstance(stmt, cst.ImportFrom):
            if isinstance(stmt.names, cst.ImportStar):
                return updated

            if stmt.relative:
                dots = "." * len(stmt.relative)
            else:
                dots = ""

            modname = ""
            if stmt.module is not None:
                modname = self._name_code(stmt.module)

            head = f"{dots}{modname}"

            kept, removed = self._split_aliases(list(stmt.names), head, is_from=True)
            if not removed:
                return updated

            if not kept:
                return self._replace_statement_with_comment_block(orig)

            new_from = _with_names(stmt, kept)
            new_line = updated.with_changes(body=[new_from])

            removed_txt = "; ".join(removed)
            return self._add_leading_comment_line(
                new_line, f"{self.marker}: {removed_txt}"
            )

        return updated


def _parse_python_module(code: str | bytes):
    """Let LibCST consume the signature once and exclude it from comment text."""
    if isinstance(code, bytes):
        encoding, _ = detect_encoding(BytesIO(code).readline)
        # Decoding with utf-8-sig would consume a mark before LibCST sees it.
        code = code.decode("utf-8" if encoding == "utf-8-sig" else encoding)
    bom = UTF8_BOM if code.startswith(UTF8_BOM) else ""
    return cst.parse_module(code), code[len(bom) :], bom


def _apply_transform(module, tx, bom):
    updated = bom + cst.MetadataWrapper(module).visit(tx).code
    if bom and tx.changed:
        # An ordinary comment can become a coding declaration on line 1 or 2.
        lines = StringIO(updated, newline=None)
        try:
            detect_encoding(lambda: lines.readline().encode("utf-8"))
        except SyntaxError as exc:
            raise ValueError(
                "Edit would create an encoding declaration incompatible with the UTF-8 BOM"
            ) from exc
    return updated, tx.changed


def comment_out_unused_function_cst(
    code, func_name, line_number, marker="SKYLOS DEADCODE"
):
    module, source, bom = _parse_python_module(code)
    tx = _CommentOutFunctionAtLine(func_name, line_number, source, marker)
    return _apply_transform(module, tx, bom)


def comment_out_unused_import_cst(
    code, import_name, line_number, marker="SKYLOS DEADCODE"
):
    module, source, bom = _parse_python_module(code)
    tx = _CommentOutImportAtLine(import_name, line_number, source, marker)
    return _apply_transform(module, tx, bom)


def _bound_name_for_import_alias(alias: cst.ImportAlias):
    if alias.asname:
        return alias.asname.name.value
    node = alias.name
    while isinstance(node, cst.Attribute):
        node = node.value
    return node.value


def _is_plain_dotted_import(alias: cst.ImportAlias):
    return (alias.asname is None) and isinstance(alias.name, cst.Attribute)


def _with_names(stmt: cst.Import | cst.ImportFrom, names: list[cst.ImportAlias]):
    """Replace the imported names, dropping a final comma outside parentheses."""
    if isinstance(stmt, cst.Import) or stmt.lpar is None:
        last = names[-1].with_changes(comma=cst.MaybeSentinel.DEFAULT)
        names = [*names[:-1], last]
    return stmt.with_changes(names=tuple(names))


class _RemoveImportAtLine(cst.CSTTransformer):
    METADATA_DEPENDENCIES = (PositionProvider,)

    def __init__(self, target_name: str, target_line: int):
        self.target_name = target_name
        self.target_line = target_line
        self.changed = False

    def _is_target_line(self, node: cst.CSTNode):
        pos = self.get_metadata(PositionProvider, node, None)
        return bool(pos and (pos.start.line <= self.target_line <= pos.end.line))

    def _filter_aliases(self, aliases):
        kept = []
        for alias in aliases:
            bound = _bound_name_for_import_alias(alias)

            if _is_plain_dotted_import(alias):
                match_keys = {bound}
            else:
                name_code = get_full_name_for_node(alias.name) or ""
                tail = name_code.split(".")[-1] if name_code else ""
                if tail:
                    match_keys = {bound, tail}
                else:
                    match_keys = {bound}

            if self.target_name in match_keys:
                self.changed = True
                continue

            kept.append(alias)
        return kept

    def leave_Import(self, orig: cst.Import, updated: cst.Import):
        if not self._is_target_line(orig):
            return updated
        kept = self._filter_aliases(updated.names)
        if not kept:
            return cst.RemoveFromParent()
        return _with_names(updated, kept)

    def leave_ImportFrom(self, orig: cst.ImportFrom, updated: cst.ImportFrom):
        if not self._is_target_line(orig):
            return updated
        if isinstance(updated.names, cst.ImportStar):
            return updated
        kept = self._filter_aliases(list(updated.names))
        if not kept:
            return cst.RemoveFromParent()
        return _with_names(updated, kept)


class _RemoveFunctionAtLine(cst.CSTTransformer):
    METADATA_DEPENDENCIES = (PositionProvider,)

    def __init__(self, func_name, target_line):
        self.func_name = func_name
        self.target_line = target_line
        self.changed = False

    def _is_target(self, node: cst.CSTNode):
        pos = self.get_metadata(PositionProvider, node, None)
        return bool(pos and pos.start.line == self.target_line)

    def leave_FunctionDef(self, orig: cst.FunctionDef, updated: cst.FunctionDef):
        target = self.func_name.split(".")[-1]
        if self._is_target(orig) and (orig.name.value == target):
            self.changed = True
            return cst.RemoveFromParent()
        return updated

    def leave_AsyncFunctionDef(
        self, orig: cst.AsyncFunctionDef, updated: cst.AsyncFunctionDef
    ):
        target = self.func_name.split(".")[-1]
        if self._is_target(orig) and (orig.name.value == target):
            self.changed = True
            return cst.RemoveFromParent()
        return updated


def remove_unused_import_cst(code, import_name, line_number):
    module, _, bom = _parse_python_module(code)
    tx = _RemoveImportAtLine(import_name, line_number)
    return _apply_transform(module, tx, bom)


def remove_unused_function_cst(code, func_name, line_number):
    module, _, bom = _parse_python_module(code)
    tx = _RemoveFunctionAtLine(func_name, line_number)
    return _apply_transform(module, tx, bom)


class _RemoveClassAtLine(cst.CSTTransformer):
    METADATA_DEPENDENCIES = (PositionProvider,)

    def __init__(self, class_name, target_line):
        self.class_name = class_name
        self.target_line = target_line
        self.changed = False

    def _is_target(self, node: cst.CSTNode):
        pos = self.get_metadata(PositionProvider, node, None)
        return bool(pos and pos.start.line == self.target_line)

    def leave_ClassDef(self, orig: cst.ClassDef, updated: cst.ClassDef):
        target = self.class_name.split(".")[-1]
        if self._is_target(orig) and (orig.name.value == target):
            self.changed = True
            return cst.RemoveFromParent()
        return updated


class _RemoveVariableAtLine(cst.CSTTransformer):
    METADATA_DEPENDENCIES = (PositionProvider,)

    def __init__(self, var_name, target_line):
        self.var_name = var_name
        self.target_line = target_line
        self.changed = False

    def _is_target_line(self, node: cst.CSTNode):
        pos = self.get_metadata(PositionProvider, node, None)
        return bool(pos and (pos.start.line <= self.target_line <= pos.end.line))

    def leave_SimpleStatementLine(
        self, orig: cst.SimpleStatementLine, updated: cst.SimpleStatementLine
    ):
        if not self._is_target_line(orig):
            return updated
        if len(updated.body) != 1:
            return updated
        stmt = updated.body[0]
        if isinstance(stmt, (cst.Assign, cst.AnnAssign)):
            self.changed = True
            return cst.RemoveFromParent()
        return updated


def remove_unused_class_cst(code, class_name, line_number):
    """Remove an unused class definition at the given line."""
    module, _, bom = _parse_python_module(code)
    tx = _RemoveClassAtLine(class_name, line_number)
    return _apply_transform(module, tx, bom)


def remove_unused_variable_cst(code, var_name, line_number):
    """Remove an unused variable assignment at the given line."""
    module, _, bom = _parse_python_module(code)
    tx = _RemoveVariableAtLine(var_name, line_number)
    return _apply_transform(module, tx, bom)
