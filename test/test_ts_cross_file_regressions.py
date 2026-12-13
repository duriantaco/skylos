from types import SimpleNamespace

from skylos.visitors.languages.typescript import _helper_declarations, helper_sinks
from skylos.visitors.languages.typescript.core import TypeScriptCore
from skylos.visitors.languages.typescript.express_taint import (
    _FileContext,
    _trpc_spec,
    scan_express_taint_sinks,
)
from skylos.visitors.languages.typescript.security_proto import scan_prototype_pollution


def _context(path, source):
    root = TypeScriptCore(str(path), source).root_node
    assert not root.has_error
    return _FileContext(source, root, str(path))


def test_helper_summary_depth_and_dependencies_are_scoped_to_the_scan(
    tmp_path, monkeypatch
):
    (tmp_path / "package.json").write_text("{}")
    importer = str(tmp_path / "app.ts")
    chain = ["start", "first", "outer", "middle", "leaf"]
    for name in chain[:-1]:
        (tmp_path / f"{name}.ts").write_text(
            f"export function {name}(value) {{ return value; }}"
        )
    leaf = tmp_path / "leaf.ts"
    leaf.write_text("export function leaf(value) { return value.trim(); }")
    targets = {name: _helper_declarations.ProjectCallable(f"./{name}", name) for name in chain}
    children = dict(zip(chain, (targets[name] for name in chain[1:])))

    def summarize(ctx, _fn, label, ancestry, _handed):
        if label in children:
            return ctx.helper_sinks.summaries(ctx.file_path, children[label], ancestry)
        return (label,) if b".trim()" in ctx.source else ()

    monkeypatch.setattr(helper_sinks, "_summarize_callable", summarize)
    scan = helper_sinks.HelperSinkAnalysis(importer)
    assert scan.summaries(importer, targets["start"], ()) == ()
    assert scan.summaries(importer, targets["first"], ()) == ("leaf",)
    leaf.write_text("export function leaf(value) { return value; }")
    new_scan = helper_sinks.HelperSinkAnalysis(importer)
    assert new_scan.summaries(importer, targets["first"], ()) == ()


def test_cross_file_dispatch_distinguishes_static_instance_and_shadowed_names(tmp_path):
    service = _context(
        tmp_path / "service.ts",
        b"""class Counter {
            static getLabel() { return "static"; }
            getLabel() { return "instance"; }
        }
        export { Counter as default };
        """,
    )
    app = _context(
        tmp_path / "app.ts",
        b"""import Counter from "./service";
        Counter.getLabel();
        new Counter().getLabel();
        function demo(Counter) { Counter.getLabel(); }
        """,
    )
    declared = app.root.named_children
    calls = [statement.named_children[0] for statement in declared[1:3]]
    shadowed_body = declared[3].child_by_field_name("body")
    calls.append(shadowed_body.named_children[0].named_children[0])
    caller = SimpleNamespace(ctx=app, source=app.source)
    static, instance, shadowed = [
        helper_sinks._resolve_callee_target(
            caller, call.child_by_field_name("function")
        )
        for call in calls
    ]
    assert shadowed is None
    assert static.exported == instance.exported == "default"
    assert not static.instance
    assert instance.instance
    for target, expected in ((static, b'"static"'), (instance, b'"instance"')):
        method = _helper_declarations.resolve_callable(service, target)
        assert expected in method.text


def test_trpc_proves_the_imported_procedure_and_ignores_local_callbacks(tmp_path):
    (tmp_path / "package.json").write_text("{}")
    (tmp_path / "routing.ts").write_text(
        'import { initTRPC as rpc } from "@trpc/server";\n'
        "const application = rpc.context<{}>().create();\n"
        "const endpoint = application.procedure;\n"
        "export { endpoint as handler };\n"
    )
    app = _context(
        tmp_path / "app.ts",
        b"""import fs from "node:fs";
        import { handler as route } from "./routing";
        const procedure = { query(fn) { return fn({input: "assets/help.txt"}); } };
        procedure.query(({ input }) => fs.readFileSync(input));
        route.input(schema).query(({ input: value }) => String(value));
        """,
    )
    handlers = [_trpc_spec(app, func) for func in app.function_nodes]
    assert [set(spec.seeded) for spec in handlers if spec is not None] == [{"value"}]
    assert not scan_express_taint_sinks(app.root, app.source, app.file_path)


def test_numeric_array_key_allowlist_is_proven_at_the_nested_write(tmp_path):
    app = _context(
        tmp_path / "table.ts",
        b"""export function table(values) {
            const output = [[0], [0]];
            for (const row in values) {
                if (row !== "0" && row !== "1") continue;
                output[row][0] = values[row];
            }
            return output;
        }""",
    )
    assert not scan_prototype_pollution(app.root, app.source, app.file_path)
