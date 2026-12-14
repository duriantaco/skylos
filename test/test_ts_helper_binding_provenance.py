import itertools
from pathlib import Path
from types import SimpleNamespace

import pytest

from skylos.visitors.languages.typescript import (
    _helper_declarations,
    express_taint,
    helper_sinks,
)
from skylos.visitors.languages.typescript.core import TypeScriptCore


def _context(text: str, filename: str):
    source = text.encode()
    root = TypeScriptCore(filename, source).root_node
    assert root is not None and not root.has_error
    return express_taint._FileContext(source, root, filename)


@pytest.mark.parametrize(
    ("barrel", "exported", "expected"),
    [
        (
            'export * from "./one.mjs"; export {pick} from "./two.mjs";',
            "pick",
            "two.mjs",
        ),
        ('export * from "./one.mjs"; export * from "./two.mjs";', "pick", None),
        ('export * from "./one.mjs";', "default", None),
        ('export {default} from "./one.mjs";', "default", "one.mjs"),
        ('export const pick = 3; export * from "./one.mjs";', "pick", None),
        ('export * from "./one.mjs"; export * from "./mirror.mjs";', "pick", "one.mjs"),
        ('export * from "./one.mjs"; export * from "./cycle.mjs";', "pick", "one.mjs"),
        (
            'export type {pick} from "./two.mjs"; export * from "./one.mjs";',
            "pick",
            "one.mjs",
        ),
        (
            'export type * from "./two.mjs"; export * from "./one.mjs";',
            "pick",
            "one.mjs",
        ),
    ],
)
def test_helper_barrel_obeys_runtime_export_identity(
    tmp_path, barrel, exported, expected
):
    (tmp_path / "package.json").write_text("{}")
    (tmp_path / "one.mjs").write_text(
        'export function pick() { return "one"; } export default function main() {}'
    )
    (tmp_path / "two.mjs").write_text('export function pick() { return "two"; }')
    (tmp_path / "mirror.mjs").write_text('export {pick} from "./one.mjs";')
    (tmp_path / "cycle.mjs").write_text('export * from "./barrel.ts";')
    (tmp_path / "barrel.ts").write_text(barrel)
    analysis = helper_sinks.HelperSinkAnalysis(str(tmp_path / "app.ts"))
    ctx, node = analysis._resolve_across_barrels(
        str(tmp_path / "barrel.ts"), _helper_declarations.ProjectCallable("./barrel.ts", exported)
    )
    actual = Path(ctx.file_path).name if node is not None else None
    assert actual == expected


def test_helper_barrel_resolves_each_shared_export_once(tmp_path, monkeypatch):
    width = 6
    (tmp_path / "package.json").write_text("{}")
    levels = [
        [tmp_path / f"barrel{level}_{i}.ts" for i in range(width)] for level in range(3)
    ]
    root = tmp_path / "root.ts"
    root.write_text("".join(f'export * from "./{path.name}";\n' for path in levels[0]))
    for paths, children in itertools.pairwise(levels):
        for path in paths:
            path.write_text(
                "".join(f'export * from "./{child.name}";\n' for child in children)
            )
    for path in levels[-1]:
        path.write_text("export const declared = 1;")
    analysis = helper_sinks.HelperSinkAnalysis(str(tmp_path / "app.ts"))
    context = analysis.context
    visits = []

    def counted(path):
        visits.append(path)
        return context(path)

    monkeypatch.setattr(analysis, "context", counted)
    target = _helper_declarations.ProjectCallable("./root.ts", "unmapped")
    assert analysis._resolve_across_barrels(str(root), target) == (None, None)
    assert len(visits) == 1 + 3 * width
    assert len(set(visits)) == len(visits)


@pytest.mark.parametrize(
    ("controller", "expected"),
    [
        (
            (
                "class Page { constructor(private readonly repo: Repo) {} "
                "handle(value: string) { return this.repo.run(value); } } new Page(new Repo());"
            ),
            True,
        ),
        (
            (
                "class Page { private readonly repo: Repo = new Repo(); "
                "handle(value: string) { return this.repo.run(value); } }"
            ),
            True,
        ),
        (
            (
                "class Page { repo = {run(s: string) { return s; }}; constructor(repo: Repo) {} "
                "handle(value: string) { return this.repo.run(value); } }"
            ),
            False,
        ),
        (
            (
                "class LocalRepo extends Repo { run(value: string) {return value;} } "
                "class Page { private readonly repo: Repo = new LocalRepo(); "
                "handle(value: string) { return this.repo.run(value); } }"
            ),
            False,
        ),
        (
            (
                "class Page { private readonly repo: Repo = new Repo(); "
                "handle(value: string) { const receiver = {repo: {run(s: string) {return s;}}, "
                "render() {return this.repo.run(value);} }; return receiver.render(); } }"
            ),
            False,
        ),
    ],
)
def test_helper_receiver_proof_follows_the_actual_constructor(controller, expected):
    ctx = _context('import {Repo} from "./repo"; ' + controller, "app.ts")
    checker = SimpleNamespace(ctx=ctx, source=ctx.source)
    callee = next(
        node
        for node in express_taint._iter_nodes(ctx.root)
        if node.type == "member_expression"
        and ctx.module_names.text(node) == "this.repo.run"
    )
    target = helper_sinks._resolve_callee_target(checker, callee)
    assert target == (
        _helper_declarations.ProjectCallable("./repo", "Repo", "run", True) if expected else None
    )


@pytest.mark.parametrize(
    ("program", "source"),
    [
        (
            (
                'import {WebSocketServer} from "ws"; const server = new WebSocketServer({}); '
                'server.on("connection", socket => { socket.on("message", msg => msg); });'
            ),
            {"msg"},
        ),
        (
            (
                'import {WebSocketServer} from "ws"; import {EventEmitter} from "node:events"; '
                "const server = new WebSocketServer({}); "
                'const local = new EventEmitter(); local.on("message", msg => msg);'
            ),
            set(),
        ),
        (
            (
                "class WebSocket { on(event, cb) {} } "
                'const local = new WebSocket(); local.on("message", msg => msg);'
            ),
            set(),
        ),
        (
            (
                'const socket = new WebSocket("wss://example.invalid"); '
                'socket.addEventListener("message", ({data: msg}) => msg);'
            ),
            {"msg"},
        ),
    ],
)
def test_websocket_taint_requires_connection_or_constructor_provenance(program, source):
    ctx = _context(program, "app.ts")
    found = {
        name
        for func in ctx.function_nodes
        if (spec := express_taint._ws_spec(ctx, func)) is not None
        for name in spec.seeded
    }
    assert found == source


@pytest.mark.parametrize(
    ("key", "registration", "expected"),
    [
        ("Query", "", []),
        ("Query", 'import { ApolloServer } from "@apollo/server";', []),
        (
            '"Query"',
            (
                'import { ApolloServer } from "@apollo/server"; '
                "const options = { resolvers }; new ApolloServer(options);"
            ),
            ["value"],
        ),
        (
            "Query",
            "function ApolloServer(options) {} new ApolloServer({resolvers});",
            [],
        ),
    ],
)
def test_graphql_source_hint_and_resolver_registration(
    monkeypatch, key, registration, expected
):
    ctx = _context(
        f"const resolvers = {{{key}: {{ label(parent, {{value}}) {{ return value; }} }}}}; "
        + registration,
        "app.ts",
    )
    observed = []

    def record(checker):
        observed.extend(checker.taint.spec.seeded)

    monkeypatch.setattr(express_taint._SinkChecker, "run", record)
    express_taint.scan_request_taint(ctx.root, ctx.source, ctx.file_path)
    assert observed == expected
