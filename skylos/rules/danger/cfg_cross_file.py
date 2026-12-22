"""Sound cross-file function summary & constant resolution for CFG taint analysis.

Extends ``ModuleCFGTaintEngine`` across project-local Python imports while
preserving Skylos's zero-bypass soundness guarantees:

- Never imports or executes target code.
- Reuses ``project_import_context`` (metadata-bound read-only AST snapshots).
- Verifies EVERY enclosing package ``__init__.py`` between the target file and
  its project/src root is non-executable (``pass`` / docstring only).
- Requires whole-project provider stability, zero escape/aliasing/mutation for
  mutable cross-file constants, and immutable globals inside cross-file helpers.
- Enforces ``plain_text_input`` (built-in ``str`` provenance, no ``str()`` or
  ``.isdigit()`` bypasses, whole-function single-binding proof) for cross-file
  pass-through validators and cross-file membership allowlists.
- Shares a single thread-local active summary call stack with intra-file
  summaries to enforce strict cycle termination and combined depth bounds.
"""

from __future__ import annotations

import ast
import sys
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING

from skylos.rules.danger.danger_fs.path_flow import (
    _helper_namespace_is_stable,
    _unique_module_function,
)
from skylos.rules.danger.import_proof import (
    _effects,
    import_environment_is_stable,
)
from skylos.rules.danger.project_helpers import (
    _effects_complete,
    plain_text_input,
    whole_project_provider_is_stable,
)
from skylos.rules.danger.project_imports import project_import_context
from skylos.rules.danger.untrusted_sources import UntrustedSourceIndex

if TYPE_CHECKING:
    from skylos.rules.danger.cfg_taint import FuncSummary, ModuleCFGTaintEngine


MAX_SUMMARY_DEPTH = 8

_MUTATING_METHODS = frozenset(
    {
        "add",
        "append",
        "clear",
        "discard",
        "extend",
        "insert",
        "pop",
        "popitem",
        "remove",
        "setdefault",
        "update",
    }
)

_READONLY_CONST_METHODS = frozenset(
    {"get", "keys", "values", "items", "fullmatch", "match"}
)

_ACTIVE_SUMMARIES = threading.local()


def _active_stack() -> set[tuple[object, str]]:
    stack = getattr(_ACTIVE_SUMMARIES, "stack", None)
    if stack is None:
        stack = set()
        _ACTIVE_SUMMARIES.stack = stack
    return stack


@contextmanager
def active_summary_frame(
    module_key: object, func_name: str, depth_exc_cls: type[Exception]
):
    """Guard combined intra-file + cross-file summary recursion and depth."""
    stack = _active_stack()
    frame = (module_key, func_name)
    if frame in stack or len(stack) >= MAX_SUMMARY_DEPTH:
        raise depth_exc_cls()
    stack.add(frame)
    try:
        yield
    finally:
        stack.discard(frame)


def module_summary_key(tree: ast.AST, file_path: str) -> object:
    """Stable identity key for cycle detection across caller/snapshot AST copies."""
    if file_path:
        try:
            return str(Path(file_path).resolve())
        except (OSError, RuntimeError, ValueError):
            return file_path
    return id(tree)


def _is_signed_number(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, (ast.UAdd, ast.USub))
        and isinstance(node.operand, ast.Constant)
        and isinstance(node.operand.value, (int, float))
    )


def _is_simple_dict(node: ast.Dict, depth: int) -> bool:
    for key, value in zip(node.keys, node.values):
        if key is None or not _is_simple_literal(key, depth + 1):
            return False
        if not _is_simple_literal(value, depth + 1):
            return False
    return True


def _is_simple_literal(node: ast.AST, depth: int = 0) -> bool:
    if depth > 4:
        return False
    if isinstance(node, ast.Constant) or _is_signed_number(node):
        return True
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return all(_is_simple_literal(elt, depth + 1) for elt in node.elts)
    if isinstance(node, ast.Dict):
        return _is_simple_dict(node, depth)
    return False


def _is_string_sequence(node: ast.AST) -> bool:
    if not isinstance(node, (ast.List, ast.Tuple)):
        return False
    return all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in node.elts)


def _plain_assign_value_ok(target_names: list[str], value: ast.AST | None) -> bool:
    if value is None:
        return True
    if "__all__" in target_names:
        return _is_string_sequence(value)
    return _is_simple_literal(value)


def _is_plain_init_assign(stmt: ast.AST) -> bool:
    if isinstance(stmt, ast.Assign):
        if not stmt.targets or not all(
            isinstance(t, ast.Name) and t.id != "__path__" for t in stmt.targets
        ):
            return False
        return _plain_assign_value_ok([t.id for t in stmt.targets], stmt.value)
    if isinstance(stmt, ast.AnnAssign):
        if not isinstance(stmt.target, ast.Name) or stmt.target.id == "__path__":
            return False
        return _plain_assign_value_ok([stmt.target.id], stmt.value)
    return False


def _is_plain_initializer(tree: ast.AST | None) -> bool:
    if not isinstance(tree, ast.Module):
        return False
    for stmt in tree.body:
        if isinstance(stmt, (ast.Pass, ast.Import, ast.ImportFrom)):
            continue
        if (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        ):
            continue
        if _is_plain_init_assign(stmt):
            continue
        return False
    return True


def _candidate_module_exists(
    module: str, source_path: Path, root: Path
) -> bool:
    """Fast O(1) stat check before constructing a full project snapshot."""
    parts = module.split(".")
    if not parts or not all(p.isidentifier() for p in parts):
        return False
    if parts[0] in sys.stdlib_module_names:
        return False
    search_roots = [root, source_path.parent]
    src_dir = root / "src"
    if src_dir.is_dir():
        search_roots.append(src_dir)
    for base_root in search_roots:
        base = base_root.joinpath(*parts)
        if base.with_suffix(".py").is_file() or (base / "__init__.py").is_file():
            return True
    return False


def _plain_ancestor_packages(
    context, target_path: Path, module: str
) -> bool:
    """Ensure every enclosing package ``__init__.py`` for ``target_path`` is plain.

    Always walks all enclosing directories between ``target_path.parent`` and the
    effective project/src root regardless of how short the resolved module alias
    spelling is.
    """
    try:
        root = context.root.resolve()
        resolved_target = target_path.resolve()
    except (OSError, RuntimeError, ValueError):
        return False
    if not resolved_target.is_relative_to(root):
        return False

    # Determine the anchor root: ``root / "src"`` if the target lives under src/,
    # otherwise ``root`` itself.
    src_root = root / "src"
    if src_root.is_dir() and resolved_target.is_relative_to(src_root):
        anchor = src_root
    else:
        anchor = root

    # Walk every enclosing package directory strictly below ``anchor`` up to
    # ``target_path.parent`` (inclusive, unless target_path itself is __init__.py).
    cur = resolved_target.parent
    if resolved_target.name == "__init__.py":
        # Target itself is a package initializer; check it and all parents.
        if not _is_plain_initializer(context.trees.get(resolved_target)):
            return False
        cur = cur.parent
    while cur != anchor and cur.is_relative_to(anchor):
        init_path = cur / "__init__.py"
        if not _is_plain_initializer(context.trees.get(init_path)):
            return False
        cur = cur.parent

    # Also verify any matched search-root package chain for ``module``.
    parts = module.split(".")
    if len(parts) > 1:
        matched_roots: list[Path] = []
        for base_root in context.search:
            base = base_root.joinpath(*parts)
            if target_path == base.with_suffix(".py") or target_path == (
                base / "__init__.py"
            ):
                matched_roots.append(base_root)
        if not matched_roots:
            return False
        for base_root in matched_roots:
            parent = base_root
            for component in parts[:-1]:
                parent = parent / component
                if not _is_plain_initializer(context.trees.get(parent / "__init__.py")):
                    return False
    return True


def _root_anchored_module_names(context, source_path: Path) -> list[str]:
    """Return canonical module names for ``source_path`` anchored at root / src."""
    try:
        root = context.root.resolve()
        resolved = source_path.resolve()
    except (OSError, RuntimeError, ValueError):
        return []
    is_pkg = bool(context.paths.get(source_path, False))
    candidates: list[str] = []
    src_root = root / "src"
    if src_root.is_dir() and resolved.is_relative_to(src_root):
        anchors = [src_root]
    else:
        anchors = [root]
    for anchor in anchors:
        if not resolved.is_relative_to(anchor):
            continue
        rel = resolved.relative_to(anchor).with_suffix("").parts
        if is_pkg:
            rel = rel[:-1]
        name = ".".join(rel)
        if name and name not in candidates:
            candidates.append(name)
    return candidates


def _resolve_relative_module(
    context, source_path: Path, level: int, rel_module: str | None
) -> str | None:
    """Resolve a relative import to a unique root-anchored project module name."""
    if level < 1:
        return None
    source_names = _root_anchored_module_names(context, source_path)
    if not source_names:
        return None
    is_pkg = bool(context.paths.get(source_path, False))
    resolved_paths: set[Path] = set()
    resolved_module: str | None = None
    for name in source_names:
        package = name if is_pkg else name.rpartition(".")[0]
        pkg_parts = [p for p in package.split(".") if p]
        # Python relative imports require at least ``level`` enclosing package
        # components (e.g. ``from .x import y`` in a top-level script has 0
        # package parts and raises ImportError at runtime).
        if level > len(pkg_parts):
            continue
        base_parts = pkg_parts[: len(pkg_parts) - (level - 1)]
        if rel_module:
            target_parts = [*base_parts, *rel_module.split(".")]
        else:
            target_parts = base_parts
        if not target_parts:
            continue
        candidate = ".".join(target_parts)
        matches = context.modules.get(candidate, ())
        if len(matches) == 1:
            resolved_paths.add(next(iter(matches)))
            # Prefer the longest root-anchored module name (never collapse
            # ``pkg.validators`` down to ``validators``).
            if resolved_module is None or len(candidate) > len(resolved_module):
                resolved_module = candidate
        elif len(matches) > 1:
            return None
    if len(resolved_paths) != 1 or resolved_module is None:
        return None
    return resolved_module


def _resolve_import_target(
    engine: ModuleCFGTaintEngine, raw_dotted: str
) -> tuple[str | None, tuple[int, str | None, str] | None, tuple[str, ...]]:
    """Classify ``raw_dotted`` against ``engine``'s top-level absolute/relative imports.

    Returns ``(absolute_qualified, relative_spec, tail_parts)``.
    """
    parts = raw_dotted.split(".")
    root = parts[0]
    tail = tuple(parts[1:])
    local_bindings = engine._local_bindings_for(engine._active_func)
    if root in local_bindings or "*" in local_bindings:
        return None, None, ()
    if any(p in engine._rebound_names for p in parts):
        return None, None, ()

    abs_mapped = engine._imports.get(root)
    if abs_mapped is not None:
        qualified = f"{abs_mapped}.{'.'.join(tail)}" if tail else abs_mapped
        return qualified, None, tail

    rel_spec = engine._relative_imports.get(root)
    if rel_spec is not None:
        return None, rel_spec, tail

    return None, None, ()


def _tree_allows_mutable_constant(
    tree: ast.AST,
    symbol_name: str,
    *,
    is_defining_tree: bool,
) -> bool:
    """Strict parent-context allowlist for a mutable container constant.

    Every reference to ``symbol_name`` (or any local ``ImportFrom`` alias of it,
    or any ``*.symbol_name`` attribute access) MUST appear in one of four
    provably read-only AST positions:
    1. The single top-level defining target in ``target_path``.
    2. Comparator of a single-op ``in`` / ``not in`` ``ast.Compare``.
    3. ``value`` of an ``ast.Subscript`` in ``ast.Load`` context.
    4. Receiver of a direct call to a method in ``_READONLY_CONST_METHODS``
       (e.g., ``D1.get(...)``, ``D1.keys()``).

    Any other use — return/yield escape, default arg, ``for``-loop iteration,
    walrus ``:=``, ``(D1 or {})[...] = ...``, dunder mutators, container
    nesting ``[D1]``, call arguments, or aliasing — is rejected.
    """
    tracked_names: set[str] = {symbol_name}

    # Pass 1: collect all import aliases at ANY scope depth; reject star imports.
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name == "*":
                    return False
                if alias.name == symbol_name:
                    tracked_names.add(alias.asname or alias.name)

    parents: dict[int, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parents[id(child)] = parent

    defining_target_ids: set[int] = set()
    if is_defining_tree and isinstance(tree, ast.Module):
        for stmt in tree.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                tgt = stmt.targets[0]
                if isinstance(tgt, ast.Name) and tgt.id == symbol_name:
                    defining_target_ids.add(id(tgt))
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                if stmt.target.id == symbol_name:
                    defining_target_ids.add(id(stmt.target))

    for node in ast.walk(tree):
        is_tracked_name = isinstance(node, ast.Name) and node.id in tracked_names
        is_tracked_attr = isinstance(node, ast.Attribute) and node.attr == symbol_name
        if not (is_tracked_name or is_tracked_attr):
            continue

        # 1. Single top-level defining target in defining module
        if id(node) in defining_target_ids:
            continue

        # Non-Load context (Store/Del) outside the defining target is never allowed
        ctx = getattr(node, "ctx", None)
        if ctx is not None and not isinstance(ctx, ast.Load):
            return False

        parent = parents.get(id(node))
        if parent is None:
            return False

        # 2. ``x in SYMBOL`` / ``x not in SYMBOL``
        if (
            isinstance(parent, ast.Compare)
            and len(parent.ops) == 1
            and isinstance(parent.ops[0], (ast.In, ast.NotIn))
            and len(parent.comparators) == 1
            and parent.comparators[0] is node
        ):
            continue

        # 3. ``SYMBOL[k]`` in Load context
        if (
            isinstance(parent, ast.Subscript)
            and isinstance(parent.ctx, ast.Load)
            and parent.value is node
        ):
            continue

        # 4. Direct read-only method call ``SYMBOL.get(...)`` / ``SYMBOL.keys()``
        if (
            isinstance(parent, ast.Attribute)
            and parent.value is node
            and parent.attr in _READONLY_CONST_METHODS
        ):
            grandparent = parents.get(id(parent))
            if isinstance(grandparent, ast.Call) and grandparent.func is parent:
                continue

        return False

    return True


def _constant_effects_stable(
    qualified_names, tree, local_symbols, *, is_mutable: bool
) -> bool:
    """Check module stability for a data constant allowing only read-only methods.

    For mutable containers (``is_mutable=True``), ``immutable_values`` is left
    EMPTY so ``effects.stable(...)`` rejects any escape into calls, returns,
    or attribute/container stores.
    """
    if not import_environment_is_stable(tree, False):
        return False
    effects = _effects(tree)
    names = set(qualified_names)
    for symbol in local_symbols:
        head, separator, rest = symbol.partition(".")
        names.update(
            value + ("." + rest if separator else "")
            for value in effects.aliases.get((None, head), ())
        )
    ancestors = {
        ".".join(name.split(".")[:index])
        for name in names
        for index in range(1, len(name.split(".")) + 1)
    }
    roots = {name.split(".", 1)[0] for name in names}

    def sensitive(name):
        return (
            name in ancestors
            or any(name.startswith(value + ".") for value in names)
            or any(name.startswith(root + ".__") for root in roots)
        )

    readonly_calls = {
        f"{name}.{method}"
        for name in names
        for method in _READONLY_CONST_METHODS
    }
    return effects.stable(
        sensitive,
        key=("cfg_const_provider", tuple(sorted(names)), is_mutable),
        callable_names=names | readonly_calls,
        opaque_ok=False,
        immutable_values=() if is_mutable else names,
    )


def _whole_project_constant_is_stable(
    context,
    target_path: Path,
    target_module: str,
    const_name: str,
    raw_dotted: str | None,
    *,
    is_mutable: bool,
) -> bool:
    """Verify a project-local constant is never rebound, patched, aliased, or mutated."""
    if context is None or not context.complete:
        return False
    qualified = f"{target_module}.{const_name}"
    key = ("cfg_cross_file_const", str(target_path), qualified, raw_dotted, is_mutable)
    cached = context.provider_results.get(key)
    if cached is not None:
        return bool(cached) and _effects_complete(context)

    names = context.qualified_names(qualified)
    stable = all(
        _constant_effects_stable(
            names,
            parsed,
            context.local_symbols(path, names),
            is_mutable=is_mutable,
        )
        for path, parsed in context.trees.items()
    )
    if not stable or not _effects_complete(context):
        context.provider_results[key] = False
        return False

    bindings = (qualified, raw_dotted) if raw_dotted else (qualified,)
    for source_path, source_tree in context.trees.items():
        if not all(
            _helper_namespace_is_stable(source_tree, binding, source_path)
            for binding in bindings
        ):
            context.provider_results[key] = False
            return False

    if is_mutable:
        for path, parsed in context.trees.items():
            if not _tree_allows_mutable_constant(
                parsed,
                const_name,
                is_defining_tree=(path == target_path),
            ):
                context.provider_results[key] = False
                return False

    context.provider_results[key] = True
    return True


def _referenced_module_globals(
    fnode: ast.FunctionDef | ast.AsyncFunctionDef,
    target_engine: ModuleCFGTaintEngine,
) -> set[str]:
    """Collect module-level constants/helpers in ``target_engine`` referenced by ``fnode``."""
    interesting = (
        set(target_engine._const_scalars)
        | set(target_engine._const_collections)
        | set(target_engine._const_dict_values)
        | set(target_engine._const_regexes)
        | set(target_engine._module_funcs)
    )
    if not interesting:
        return set()
    visited_funcs: set[str] = {fnode.name}
    pending: list[ast.AST] = [fnode]
    referenced: set[str] = set()
    while pending:
        cur_fn = pending.pop()
        local_bindings = target_engine._local_bindings_for(cur_fn)
        for node in ast.walk(cur_fn):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                if node.id in interesting and node.id not in local_bindings:
                    referenced.add(node.id)
                    if (
                        node.id in target_engine._module_funcs
                        and node.id not in visited_funcs
                    ):
                        visited_funcs.add(node.id)
                        pending.append(target_engine._module_funcs[node.id])
    return referenced


def _resolve_target_module_and_symbol(
    engine: ModuleCFGTaintEngine,
    raw_dotted: str,
) -> tuple[object, Path, str, str, str] | None:
    """Resolve ``raw_dotted`` to ``(context, target_path, target_module, symbol, qualified)``."""
    if (
        not engine.file_path
        or not engine.project_root
        or engine._dynamic_rebind
        or engine._computed_attr_writes
    ):
        return None

    abs_qualified, rel_spec, tail = _resolve_import_target(engine, raw_dotted)
    if abs_qualified is None and rel_spec is None:
        return None

    try:
        source_path = Path(engine.file_path).resolve()
        root = Path(engine.project_root).resolve()
    except (OSError, RuntimeError, ValueError):
        return None

    if abs_qualified is not None:
        module, sep, symbol = abs_qualified.rpartition(".")
        if not sep or not module or not symbol:
            return None
        # Mark cross-file consultation BEFORE the existence check so standalone
        # callers cannot reuse a stale negative cache entry if the module is
        # added to disk between scans.
        if module.split(".", 1)[0] not in sys.stdlib_module_names:
            engine._cross_file_used = True
        if not _candidate_module_exists(module, source_path, root):
            return None
        context = project_import_context(engine.tree, engine.file_path, root)
        if context is None:
            return None
        qualified = abs_qualified
    else:
        level, rel_mod, imported_name = rel_spec  # type: ignore[misc]
        engine._cross_file_used = True
        context = project_import_context(engine.tree, engine.file_path, root)
        if context is None:
            return None
        if not tail:
            if not rel_mod:
                return None
            module = _resolve_relative_module(context, source_path, level, rel_mod)
            if not module:
                return None
            symbol = imported_name
        else:
            sub_mod = f"{rel_mod}.{imported_name}" if rel_mod else imported_name
            if len(tail) > 1:
                sub_mod = f"{sub_mod}.{'.'.join(tail[:-1])}"
            module = _resolve_relative_module(context, source_path, level, sub_mod)
            if not module:
                return None
            symbol = tail[-1]
        qualified = f"{module}.{symbol}"

    matches = context.modules.get(module, ())
    if len(matches) != 1:
        return None
    target_path = next(iter(matches))
    if target_path == context.source:
        return None
    if not _plain_ancestor_packages(context, target_path, module):
        return None
    if target_path not in context.trees:
        return None
    return context, target_path, module, symbol, qualified


def _verify_symbol_stability(
    context, target_path: Path, qualified: str, raw_dotted: str
) -> bool:
    key = ("cfg_cross_file_symbol", str(target_path), qualified, raw_dotted)
    cached = context.provider_results.get(key)
    if cached is not None:
        return bool(cached) and _effects_complete(context)
    if not whole_project_provider_is_stable(context, qualified):
        context.provider_results[key] = False
        return False
    for source_path, source_tree in context.trees.items():
        if not all(
            _helper_namespace_is_stable(source_tree, binding, source_path)
            for binding in (qualified, raw_dotted)
        ):
            context.provider_results[key] = False
            return False
    context.provider_results[key] = True
    return True


def _count_scope_bindings(
    scope: ast.FunctionDef | ast.AsyncFunctionDef, var_name: str
) -> int:
    """Count ALL bindings of ``var_name`` anywhere in ``scope`` (no nested defs)."""
    count = 0
    fn_args = scope.args
    for arg in (
        *(fn_args.posonlyargs or ()),
        *(fn_args.args or ()),
        *(fn_args.kwonlyargs or ()),
    ):
        if arg.arg == var_name:
            count += 1
    if fn_args.vararg and fn_args.vararg.arg == var_name:
        count += 1
    if fn_args.kwarg and fn_args.kwarg.arg == var_name:
        count += 1

    stack: list[ast.AST] = list(scope.body)
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if cur.name == var_name:
                count += 1
            # A nested closure with ``nonlocal var_name`` can rebind ``var_name``
            # before the call site!
            for nested in ast.walk(cur):
                if isinstance(nested, ast.Nonlocal) and var_name in nested.names:
                    count += 2
                    break
            continue
        if isinstance(cur, ast.ClassDef):
            if cur.name == var_name:
                count += 1
            continue
        if isinstance(cur, ast.Lambda):
            continue
        if isinstance(cur, ast.Name) and isinstance(cur.ctx, (ast.Store, ast.Del)):
            if cur.id == var_name:
                count += 1
        elif isinstance(cur, (ast.Global, ast.Nonlocal)):
            if var_name in cur.names:
                count += 2  # Non-local variable can be mutated externally
        elif isinstance(cur, ast.ExceptHandler):
            if cur.name == var_name:
                count += 1
        elif isinstance(cur, ast.Import):
            for alias in cur.names:
                local = alias.asname or alias.name.split(".", 1)[0]
                if local == var_name:
                    count += 1
        elif isinstance(cur, ast.ImportFrom):
            for alias in cur.names:
                if alias.name == "*":
                    count += 2
                elif (alias.asname or alias.name) == var_name:
                    count += 1
        elif hasattr(ast, "MatchAs") and isinstance(cur, ast.MatchAs):
            if cur.name == var_name:
                count += 1
        elif hasattr(ast, "MatchStar") and isinstance(cur, ast.MatchStar):
            if cur.name == var_name:
                count += 1
        elif hasattr(ast, "MatchMapping") and isinstance(cur, ast.MatchMapping):
            if cur.rest == var_name:
                count += 1
        for child in ast.iter_child_nodes(cur):
            stack.append(child)
    return count


def _stmt_contains_node(stmt: ast.AST, target: ast.AST) -> bool:
    for node in ast.walk(stmt):
        if node is target:
            return True
    return False


def _single_prior_assignment(
    scope: ast.AST | None, var_name: str, use_node: ast.AST
) -> ast.AST | None:
    """Return the RHS of ``var_name`` iff it is bound ONCE in ``scope.body``
    strictly before the statement containing ``use_node`` (allowing only a
    single post-use self-reassignment ``var = validate(var)`` when ``use_node``
    is inside that RHS).
    """
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return None

    use_idx = -1
    for idx, stmt in enumerate(scope.body):
        if _stmt_contains_node(stmt, use_node):
            use_idx = idx
            break
    if use_idx < 0:
        return None

    total_bindings = _count_scope_bindings(scope, var_name)
    # Allow either:
    #   (a) exactly 1 binding in the entire function, at top-level before ``use_idx``
    #   (b) exactly 2 bindings where the 2nd is the enclosing ``var_name = <use_node>``
    #       statement at ``use_idx`` (e.g. ``col = request.args.get("c"); col = checked(col)``).
    enclosing_rebinds_var = False
    enclosing_stmt = scope.body[use_idx]
    if isinstance(enclosing_stmt, ast.Assign) and len(enclosing_stmt.targets) == 1:
        tgt = enclosing_stmt.targets[0]
        if isinstance(tgt, ast.Name) and tgt.id == var_name:
            enclosing_rebinds_var = True
    elif isinstance(enclosing_stmt, ast.AnnAssign) and isinstance(
        enclosing_stmt.target, ast.Name
    ):
        if enclosing_stmt.target.id == var_name:
            enclosing_rebinds_var = True

    allowed_bindings = 2 if enclosing_rebinds_var else 1
    if total_bindings != allowed_bindings:
        return None

    # Now locate the unique top-level assignment strictly BEFORE ``use_idx``.
    for idx in range(use_idx):
        stmt = scope.body[idx]
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            tgt = stmt.targets[0]
            if isinstance(tgt, ast.Name) and tgt.id == var_name:
                return stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            if stmt.target.id == var_name and stmt.value is not None:
                return stmt.value
    return None


def expr_is_proven_plain_text(
    engine: ModuleCFGTaintEngine,
    arg_expr: ast.AST,
    arg_fact,
    use_node: ast.AST,
) -> bool:
    """Prove ``arg_expr`` evaluates to a built-in ``str`` or literal constant.

    Rejects ``str(x)`` (because ``str(EvilStr)`` preserves the subclass) and
    rejects ``SAFE_SCALAR`` from ``x.isdigit()`` (any object can define
    ``isdigit``).
    """
    from skylos.rules.danger.cfg_taint import SAFE_CONST, TAINT_NONE, VAL_CONST

    if arg_fact is not None and arg_fact.taint == TAINT_NONE and (
        (arg_fact.safe_flags & SAFE_CONST) and arg_fact.val_kind == VAL_CONST
    ):
        return True

    if not engine.file_path or not engine.project_root:
        return False

    cache_key = (id(use_node), id(arg_expr))
    cached = engine._plain_text_cache.get(cache_key)
    if cached is not None:
        return cached

    candidate = arg_expr
    if isinstance(arg_expr, ast.Name):
        resolved = _single_prior_assignment(engine._active_func, arg_expr.id, use_node)
        if resolved is None:
            engine._plain_text_cache[cache_key] = False
            return False
        candidate = resolved

    if engine._builder_sources is None:
        engine._builder_sources = UntrustedSourceIndex(engine.tree)
    engine._cross_file_used = True
    result = plain_text_input(
        candidate,
        engine._active_func,
        engine.tree,
        engine.file_path,
        engine.project_root,
        engine._builder_sources,
    )
    engine._plain_text_cache[cache_key] = result
    return result


def passthrough_args_proven_plain_text(
    engine: ModuleCFGTaintEngine,
    summary: FuncSummary,
    call: ast.Call,
    arg_facts: list,
    kw_facts: list,
) -> bool:
    """Verify every argument flowing into a pass-through parameter is plain text."""
    from skylos.rules.danger.cfg_taint import TAINT_ALL

    if not any(m != TAINT_ALL for m in summary.param_ret_masks):
        return True
    for idx, (arg_expr, arg_fact) in enumerate(zip(call.args, arg_facts)):
        if isinstance(arg_expr, ast.Starred):
            return False
        if (
            idx < summary.pos_param_count
            and idx < len(summary.param_ret_masks)
            and summary.param_ret_masks[idx] != TAINT_ALL
        ):
            if not expr_is_proven_plain_text(engine, arg_expr, arg_fact, call):
                return False
    name_to_idx = {n: i for i, n in enumerate(summary.param_names)}
    for kw, kw_fact in zip(call.keywords, kw_facts):
        if kw.arg is None:
            return False
        pidx = name_to_idx.get(kw.arg)
        if pidx is not None and summary.param_ret_masks[pidx] != TAINT_ALL:
            if not expr_is_proven_plain_text(engine, kw.value, kw_fact, call):
                return False
    return True


def resolve_cross_file_summary(
    engine: ModuleCFGTaintEngine,
    call: ast.Call,
    raw_dotted: str,
    arg_facts: list,
    kw_facts: list,
) -> FuncSummary | None:
    """Resolve and summarize an imported project-local function with soundness proofs."""
    from skylos.rules.danger.cfg_taint import (
        FuncSummary,
        _CFGBudgetExceeded,
        _SummaryDepthExceeded,
        get_module_cfg_taint_engine,
    )

    cache_key = (id(engine._active_func), raw_dotted)
    if cache_key in engine._cross_file_summaries:
        cached = engine._cross_file_summaries[cache_key]
        if cached is _BUDGET_FAILED:
            raise _CFGBudgetExceeded()
        summary = cached  # type: ignore[assignment]
    else:
        located = _resolve_target_module_and_symbol(engine, raw_dotted)
        if located is None:
            engine._cross_file_summaries[cache_key] = None
            return None

        context, target_path, target_module, func_name, qualified = located
        target_tree = context.trees[target_path]
        function = _unique_module_function(target_tree, func_name, target_path)
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            engine._cross_file_summaries[cache_key] = None
            return None

        if not _verify_symbol_stability(context, target_path, qualified, raw_dotted):
            engine._cross_file_summaries[cache_key] = None
            return None

        target_engine = get_module_cfg_taint_engine(
            target_tree, target_path, project_root=engine.project_root
        )
        if target_engine._dynamic_rebind or func_name not in target_engine._module_funcs:
            engine._cross_file_summaries[cache_key] = None
            return None

        # Verify every module-level global/helper in target_module that ``function``
        # relies on is immutable and stable across the whole project!
        for global_name in _referenced_module_globals(function, target_engine):
            if global_name in target_engine._module_funcs:
                global_qualified = f"{target_module}.{global_name}"
                if not _verify_symbol_stability(
                    context, target_path, global_qualified, global_name
                ):
                    engine._cross_file_summaries[cache_key] = None
                    return None
            else:
                if global_name in target_engine._mutable_const_names:
                    engine._cross_file_summaries[cache_key] = None
                    return None
                if not _whole_project_constant_is_stable(
                    context,
                    target_path,
                    target_module,
                    global_name,
                    None,
                    is_mutable=False,
                ):
                    engine._cross_file_summaries[cache_key] = None
                    return None

        try:
            summary = target_engine._get_summary(func_name)
        except _SummaryDepthExceeded:
            # Depth/cycle failures depend on the caller stack; do not permanently cache.
            raise
        except _CFGBudgetExceeded:
            engine._cross_file_summaries[cache_key] = _BUDGET_FAILED
            raise

        if summary is not None and summary.returns_passthrough_param:
            summary = FuncSummary(
                param_names=summary.param_names,
                param_ret_masks=summary.param_ret_masks,
                fresh_ret_mask=summary.fresh_ret_mask,
                ret_safe_flags=summary.ret_safe_flags,
                const_fact=summary.const_fact,
                pos_param_count=summary.pos_param_count,
                returns_passthrough_param=True,
                requires_plain_text_args=True,
            )

        engine._cross_file_summaries[cache_key] = summary

    if summary is None:
        return None
    if summary.requires_plain_text_args:
        if engine._summarizing_depth > 0:
            # Propagate plain-text requirement up to the enclosing wrapper summary!
            engine._summary_saw_plain_text_req = True
        elif not passthrough_args_proven_plain_text(
            engine, summary, call, arg_facts, kw_facts
        ):
            return None
    return summary


def resolve_cross_file_constant(
    engine: ModuleCFGTaintEngine,
    raw_dotted: str,
    kind: str,
):
    """Resolve an imported project-local constant collection, dict values, or regex.

    ``kind`` is one of ``"collection"``, ``"dict_values"``, ``"regex"``.
    """
    from skylos.rules.danger.cfg_taint import get_module_cfg_taint_engine

    cache_key = (id(engine._active_func), kind, raw_dotted)
    if cache_key in engine._cross_file_constants:
        return engine._cross_file_constants[cache_key]

    located = _resolve_target_module_and_symbol(engine, raw_dotted)
    if located is None:
        engine._cross_file_constants[cache_key] = None
        return None

    context, target_path, target_module, const_name, _qualified = located
    target_tree = context.trees[target_path]
    target_engine = get_module_cfg_taint_engine(
        target_tree, target_path, project_root=engine.project_root
    )
    if target_engine._dynamic_rebind:
        engine._cross_file_constants[cache_key] = None
        return None

    if kind == "collection":
        value = target_engine._const_collections.get(const_name)
    elif kind == "dict_values":
        value = target_engine._const_dict_values.get(const_name)
    elif kind == "regex":
        value = target_engine._const_regexes.get(const_name)
        if value is not None and not target_engine._provider_is_stable("re.compile"):
            value = None
    else:
        value = None

    if value is None:
        engine._cross_file_constants[cache_key] = None
        return None

    is_mutable = const_name in target_engine._mutable_const_names
    if not _whole_project_constant_is_stable(
        context,
        target_path,
        target_module,
        const_name,
        raw_dotted,
        is_mutable=is_mutable,
    ):
        engine._cross_file_constants[cache_key] = None
        return None

    engine._cross_file_constants[cache_key] = value
    return value


_BUDGET_FAILED = object()
