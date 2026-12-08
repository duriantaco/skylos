import pytest

from skylos.visitors.languages.typescript import scan_typescript_file
from skylos.visitors.languages.typescript.core import TypeScriptCore
from skylos.visitors.languages.typescript.express_taint import (
    _FileContext,
    _HandlerSpec,
    _iter_nodes,
)
from skylos.visitors.languages.typescript.js_module_names import call_arguments
from skylos.visitors.languages.typescript.security_dom_redirect import (
    _BrowserTaint,
    _target_guarded,
)


@pytest.mark.parametrize(
    ("source", "rule"),
    [
        (
            """
            export function collectViews(router: string[]) {
                const query = new URLSearchParams(window.location.search);
                const view = query.get("view") ?? "summary";
                router.push(view);
                return router;
            }
            """,
            "SKY-D230",
        ),
        (
            """
            export function preview() {
                const location = {search: "?tab=overview", href: ""};
                const query = new URLSearchParams(location.search);
                location.href = query.get("tab") ?? "summary";
                return location;
            }
            """,
            "SKY-D230",
        ),
        (
            """
            export function goToHelp() {
                let destination = new URLSearchParams(window.location.search).get("view");
                destination = "/help";
                window.location.assign(destination);
            }
            """,
            "SKY-D230",
        ),
        (
            """
            export function help() {
                const destination = "/help";
                {
                    const destination = new URLSearchParams(window.location.search).get("view");
                    console.log(destination);
                }
                window.location.assign(destination);
            }
            """,
            "SKY-D230",
        ),
        (
            """
            export function fillTable() {
                const Object = {entries() { return [[0, 7], [1, 8]]; }};
                const table = [[0], [0]];
                for (const [row, value] of Object.entries()) {
                    table[row][0] = value;
                }
                return table;
            }
            """,
            "SKY-D510",
        ),
        (
            """
            export function indexRows() {
                const table = [[0], [0]];
                for (const [, row] of Object.entries({left: 0, right: 1})) {
                    table[row][0] = 5;
                }
                return table;
            }
            """,
            "SKY-D510",
        ),
    ],
)
def test_benign_browser_and_entries_controls_are_quiet(tmp_path, source, rule):
    path = tmp_path / "browser.ts"
    path.write_text(source)
    findings = scan_typescript_file(str(path))[7]
    assert not [finding for finding in findings if finding["rule_id"] == rule]


@pytest.mark.parametrize(
    ("condition", "covered"),
    [
        ('topic === "/help"', True),
        ('["/help", "/about"].includes(topic)', True),
        ('other === "/help"', False),
        ('["/help", "/about"].includes(other)', False),
    ],
)
def test_guard_proves_the_value_at_the_actual_use(condition, covered):
    source = (
        "function demo(topic: string, other: string) {"
        ' const label = encodeURIComponent("summary");'
        f" if ({condition}) record(topic, label);"
        "}"
    ).encode()
    root = TypeScriptCore("abstract.ts", source).root_node
    scope = root.named_children[0]
    taint = _BrowserTaint(
        _FileContext(source, root, "abstract.ts"), _HandlerSpec(scope, "browser")
    )
    call = next(
        node
        for node in _iter_nodes(scope)
        if node.type == "call_expression"
        and node.child_by_field_name("function").text == b"record"
    )
    assert _target_guarded(call_arguments(call)[0], call, taint) is covered
