import ast
from skylos.rules.base import SkylosRule
from skylos.analysis.control_flow import evaluate_static_bool


_MATCH_NODE = getattr(ast, "Match", None)
_MATCH_CASE_NODE = getattr(ast, "match_case", None)

_BODY_NODE_TYPES = tuple(
    node_type
    for node_type in (
        ast.Module,
        ast.FunctionDef,
        ast.AsyncFunctionDef,
        ast.ClassDef,
        ast.If,
        ast.For,
        ast.AsyncFor,
        ast.While,
        ast.With,
        ast.AsyncWith,
        ast.Try,
        getattr(ast, "TryStar", None),
        ast.ExceptHandler,
        _MATCH_CASE_NODE,
    )
    if node_type is not None
)


def _iter_is_statically_empty(node):
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return len(node.elts) == 0
    if isinstance(node, ast.Dict):
        return len(node.keys) == 0
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return len(node.value) == 0
    return False


def _function_scope_nodes(function):
    stack = list(reversed(function.body))
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            # Defaults and decorators execute in the enclosing scope; bodies do not.
            children = [*node.args.defaults, *node.args.kw_defaults]
            children.extend(getattr(node, "decorator_list", ()))
        elif isinstance(node, ast.ClassDef):
            children = [*node.bases, *node.keywords, *node.decorator_list]
        else:
            children = list(ast.iter_child_nodes(node))
        stack.extend(reversed([child for child in children if child is not None]))


class UnreachableCodeRule(SkylosRule):
    rule_id = "SKY-UC001"
    name = "Unreachable Code"

    def __init__(self):
        self._generator_markers = set()

    @staticmethod
    def _is_empty_yield(node):
        if not isinstance(node, ast.Yield):
            return False
        return node.value is None or (
            isinstance(node.value, ast.Constant) and node.value.value is None
        )

    def _update_generator_markers(self, node):
        if isinstance(node, ast.Module):
            self._generator_markers.clear()
            return
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return
        scoped_nodes = list(_function_scope_nodes(node))
        yields = [
            child
            for child in scoped_nodes
            if isinstance(child, (ast.Yield, ast.YieldFrom))
        ]
        if len(yields) != 1 or not self._is_empty_yield(yields[0]):
            return
        marker = yields[0]
        self._generator_markers.update(
            id(child)
            for child in scoped_nodes
            if isinstance(child, ast.Expr) and child.value is marker
        )

    def _dead_branch_finding(self, node, stmts, filename, basename, msg, value):
        first = self._first_redundant_statement(stmts)
        if first is None:
            return None
        return self._mk(
            filename,
            basename,
            line=getattr(first, "lineno", node.lineno),
            col=getattr(first, "col_offset", node.col_offset),
            msg=msg,
            value=value,
            kind="dead_branch",
        )

    def _check_if_branch(self, node, filename, basename):
        cond = evaluate_static_bool(node.test, file_path=filename)
        if cond is False and node.body:
            finding = self._dead_branch_finding(
                node,
                node.body,
                filename,
                basename,
                "Dead code: condition is always False",
                "if_false",
            )
            return finding, False, True
        if cond is True and node.orelse:
            finding = self._dead_branch_finding(
                node,
                node.orelse,
                filename,
                basename,
                "Dead code: else branch after condition that is always True",
                "else_after_true",
            )
            return finding, True, False
        return None, True, True

    def _check_while_branch(self, node, filename, basename):
        cond = evaluate_static_bool(node.test, file_path=filename)
        if cond is False and node.body:
            finding = self._dead_branch_finding(
                node,
                node.body,
                filename,
                basename,
                "Dead code: loop body never runs because condition is always False",
                "while_false",
            )
            return finding, False, True
        return None, True, True

    def _check_for_branch(self, node, filename, basename):
        if _iter_is_statically_empty(node.iter) and node.body:
            finding = self._dead_branch_finding(
                node,
                node.body,
                filename,
                basename,
                (
                    "Dead code: loop body never runs because iterable is "
                    "statically empty"
                ),
                "for_empty_iterable",
            )
            return finding, False, True
        return None, True, True

    def _check_branch_condition(self, node, filename, basename):
        if isinstance(node, ast.If):
            return self._check_if_branch(node, filename, basename)
        if isinstance(node, ast.While):
            return self._check_while_branch(node, filename, basename)
        if isinstance(node, ast.For):
            return self._check_for_branch(node, filename, basename)
        return None, True, True

    def _collect_block_findings(
        self, stmts, filename, basename, *, check_nested_match
    ):
        findings = []
        if not isinstance(stmts, list) or not stmts:
            return findings
        finding = self._first_unreachable_in_block(stmts, filename, basename)
        if finding:
            findings.append(finding)
        if check_nested_match and _MATCH_NODE is not None:
            for stmt in stmts:
                if isinstance(stmt, _MATCH_NODE):
                    for case in stmt.cases:
                        findings.extend(
                            self._collect_block_findings(
                                case.body,
                                filename,
                                basename,
                                check_nested_match=True,
                            )
                        )
        return findings

    def _blocks_to_check(self, node, *, check_body, check_orelse, check_handlers):
        blocks = []
        if check_body:
            blocks.append(getattr(node, "body", None))
        if check_orelse:
            blocks.append(getattr(node, "orelse", None))
        blocks.append(getattr(node, "finalbody", None))
        if check_handlers:
            for handler in getattr(node, "handlers", ()) or ():
                blocks.append(getattr(handler, "body", None))
        return blocks

    def visit_node(self, node, context):
        if not isinstance(node, _BODY_NODE_TYPES):
            return None

        self._update_generator_markers(node)

        filename = context.get("filename", "")
        basename = (
            str(filename).replace("\\", "/").rsplit("/", 1)[-1] if filename else ""
        )

        findings = []
        branch_finding, check_body, check_orelse = self._check_branch_condition(
            node, filename, basename
        )
        if branch_finding:
            findings.append(branch_finding)

        node_types = getattr(self, "node_types", None)
        check_nested_match = (
            _MATCH_CASE_NODE is not None
            and node_types is not None
            and _MATCH_CASE_NODE not in node_types
        )
        check_handlers = (
            node_types is not None and ast.ExceptHandler not in node_types
        )

        for block in self._blocks_to_check(
            node,
            check_body=check_body,
            check_orelse=check_orelse,
            check_handlers=check_handlers,
        ):
            findings.extend(
                self._collect_block_findings(
                    block,
                    filename,
                    basename,
                    check_nested_match=check_nested_match,
                )
            )

        return findings

    def _mk(self, filename, basename, line, col, msg, value, kind="unreachable"):
        return {
            "rule_id": self.rule_id,
            "kind": "quality",
            "severity": "MEDIUM",
            "type": kind,
            "name": "unreachable",
            "simple_name": "unreachable",
            "value": value,
            "threshold": 0,
            "message": msg,
            "file": filename,
            "basename": basename,
            "line": int(line) if line is not None else 1,
            "col": int(col) if col is not None else 0,
        }

    def _first_redundant_statement(self, stmts):
        return next(
            (stmt for stmt in stmts if id(stmt) not in self._generator_markers), None
        )

    def _first_unreachable_in_block(self, stmts, filename, basename):
        terminated_by = None

        for stmt in stmts:
            if terminated_by is not None:
                if id(stmt) in self._generator_markers:
                    continue
                return self._mk(
                    filename,
                    basename,
                    line=getattr(stmt, "lineno", 1),
                    col=getattr(stmt, "col_offset", 0),
                    msg=f"Unreachable code: statement follows a {terminated_by}",
                    value=terminated_by,
                    kind="unreachable",
                )

            if self._stmt_terminates_block(stmt):
                terminated_by = self._terminator_kind(stmt)

        return None

    def _stmt_terminates_block(self, stmt):
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            return True

        if isinstance(stmt, ast.If):
            cond = evaluate_static_bool(stmt.test)
            if cond is True:
                return self._block_terminates(stmt.body)
            if cond is False:
                return bool(stmt.orelse) and self._block_terminates(stmt.orelse)
            return (
                bool(stmt.orelse)
                and self._block_terminates(stmt.body)
                and self._block_terminates(stmt.orelse)
            )

        if isinstance(stmt, ast.While):
            cond = evaluate_static_bool(stmt.test)
            return cond is True and not self._has_current_loop_break(stmt.body)

        return False

    def _block_terminates(self, stmts):
        return any(self._stmt_terminates_block(stmt) for stmt in stmts)

    def _terminator_kind(self, stmt):
        if isinstance(stmt, ast.Return):
            return "return"
        if isinstance(stmt, ast.Raise):
            return "raise"
        if isinstance(stmt, ast.Break):
            return "break"
        if isinstance(stmt, ast.Continue):
            return "continue"
        if isinstance(stmt, ast.If):
            return "return"
        if isinstance(stmt, ast.While):
            return "loop that cannot fall through"
        return "return"

    def _has_current_loop_break(self, stmts):
        stack = list(reversed(stmts))
        boundary_nodes = (
            ast.For,
            ast.AsyncFor,
            ast.While,
            ast.FunctionDef,
            ast.AsyncFunctionDef,
            ast.ClassDef,
            ast.Lambda,
        )

        while stack:
            node = stack.pop()
            if isinstance(node, ast.Break):
                return True
            if isinstance(node, boundary_nodes):
                continue
            stack.extend(reversed(list(ast.iter_child_nodes(node))))

        return False
