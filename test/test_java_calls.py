"""Every way Java code can use a type or call a method, and what is not a use."""

import json
import logging

import pytest

from skylos.analyzer import analyze

BODIES = {
    "new": "new A();",
    "local": "A a = null; System.out.println(a);",
    "array": "A[] a = null; System.out.println(a);",
    "new array": "System.out.println(new A[3]);",
    "cast": "Object o = null; System.out.println((A) o);",
    "instanceof": "Object o = null; System.out.println(o instanceof A);",
    "instanceof name": "Object o = null; if (o instanceof A a) { System.out.println(a); }",
    "class literal": "System.out.println(A.class);",
    "generic": "java.util.List<A> l = null; System.out.println(l);",
    "nested generic": "java.util.Map<String, java.util.List<A>> m = null; System.out.println(m);",
    "wildcard": "java.util.List<? extends A> l = null; System.out.println(l);",
    "catch": "try { } catch (A e) { }",
    "multi catch": "try { } catch (RuntimeException | A e) { }",
    "method ref": "java.util.function.Supplier<Object> s = A::new; s.get();",
    "switch pattern": "Object o = null; switch (o) { case A a -> { } default -> { } }",
    "generic call": "java.util.Collections.<A>emptyList();",
    "static call": "A.go();",
    "static field": "System.out.println(A.N);",
    "foreach": "for (A a : new A[0]) { }",
    "lambda param": "java.util.function.Consumer<Object> c = (A a) -> { };",
    "anonymous": "Object o = new A() { }; System.out.println(o);",
    "qualified": "System.out.println(new app.A());",
    "try resource": "try (A a = null) { }",
    "varargs call": "System.out.println(java.util.Arrays.asList(new A()));",
    "method ref static": "Runnable r = A::go; r.run();",
}

MEMBERS = {
    "field": "private A f;",
    "generic field": "private java.util.Map<String, A> f;",
    "param": "void m(A a) { }",
    "varargs": "void m(A... a) { }",
    "return": "A m() { return null; }",
    "throws": "void m() throws A { }",
    "type bound": "<T extends A> void m() { }",
    "class bound": "static class Z<T extends A> { }",
    "extends": "static class Z extends A { }",
    "extends generic": "static class Z extends java.util.ArrayList<A> { }",
    "implements": "static class Z implements A { }",
    "annotation": "@A void m() { }",
    "annotation arg": "@SuppressWarnings(A.N) void m() { }",
    "record component": "record Z(A a) { }",
    "permits": "sealed interface Z permits A { }",
    "super bound": "void m(java.util.List<? super A> a) { }",
    "array return": "A[] m() { return null; }",
    "interface method": "interface Z { A get(); }",
    "field init": "static Object f = new A();",
    "static init": "static { new A(); }",
    "ctor param": "Main(A a) { }",
    "enum ctor": "enum Z { X(new A()); Z(Object o) { } }",
    "default annotation": "@interface Z { Class<?> value() default A.class; }",
}

CALLS = {
    "var call": "Cell c = make(); c.target();",
    "new call": "new Cell().target();",
    "chain": "make().target();",
    "field chain": "holder.cell.target();",
    "array": "cells[0].target();",
    "var": "var c = make(); c.target();",
    "foreach": "for (var c : cells) c.target();",
    "lambda": "java.util.function.Consumer<Cell> f = c -> c.target(); f.accept(make());",
    "method ref": "Runnable r = make()::target; r.run();",
    "type method ref": "java.util.function.Consumer<Cell> f = Cell::target; f.accept(make());",
    "cast call": "((Cell) (Object) make()).target();",
    "ternary": "(cells == null ? make() : null).target();",
    "stream": "java.util.Arrays.stream(cells).forEach(Cell::target);",
    "stream lambda": "java.util.Arrays.stream(cells).map(c -> { c.target(); return 1; }).count();",
}

MAIN = """package app;
public class Main {
  %s
  static Cell make() { return new Cell(); }
  static Cell[] cells = { make() };
  static class Holder { Cell cell = make(); }
  static Holder holder = new Holder();
  public static void main(String[] args) {
    System.out.println(new Other());
    new Main();
    %s
  }
}
"""
CELL = """package app;
class Cell {
  private int n = 1;
  void target() { System.out.println(n); }
  void idle() { System.out.println(n); }
}
"""
OTHER = """package app;
class Other {
  void target() { System.out.println(2); }
}
"""
TYPE = """package app;
class A {
  static final String N = "n";
  static void go() { System.out.println(N); }
}
"""


def unused(tmp_path, files):
    logging.disable(logging.CRITICAL)
    try:
        for name, source in files.items():
            path = tmp_path / "app" / name
            path.parent.mkdir(exist_ok=True)
            path.write_text(source, encoding="utf-8")
        result = json.loads(analyze(str(tmp_path), conf=60, grep_verify=True))
    finally:
        logging.disable(logging.NOTSET)
    return {
        item["full_name"]
        for kind in ("unused_functions", "unused_classes")
        for item in result[kind]
    }


def unused_types(tmp_path, member="", body=""):
    files = {
        "A.java": TYPE,
        "U.java": "package app;\nclass U { }\n",
        "Cell.java": CELL,
        "Other.java": OTHER,
        "Main.java": MAIN % (member, body),
    }
    return unused(tmp_path, files) & {"A", "U"}


@pytest.mark.parametrize("position", BODIES)
def test_a_type_named_in_a_statement_is_used(tmp_path, position):
    assert unused_types(tmp_path, body=BODIES[position]) == {"U"}


@pytest.mark.parametrize("position", MEMBERS)
def test_a_type_named_in_a_declaration_is_used(tmp_path, position):
    assert unused_types(tmp_path, member=MEMBERS[position]) == {"U"}


@pytest.mark.parametrize("body", ["", 'System.out.println("A");', "/* A */"])
def test_a_type_nobody_names_is_unused(tmp_path, body):
    assert unused_types(tmp_path, body=body) == {"A", "U"}


def unused_methods(tmp_path, member="", body="", **more):
    files = {
        "Cell.java": CELL,
        "Other.java": OTHER,
        "Main.java": MAIN % (member, body),
        **{f"{name}.java": source for name, source in more.items()},
    }
    return {name for name in unused(tmp_path, files) if "." in name}


@pytest.mark.parametrize("call", CALLS)
def test_a_method_called_on_any_receiver_is_used(tmp_path, call):
    found = unused_methods(tmp_path, body=CALLS[call])
    assert "Cell.target" not in found
    assert "Cell.idle" in found


@pytest.mark.parametrize(
    "body",
    [
        "",
        "new Other().target();",
        'System.out.println("target");',
        "int target = 1; System.out.println(target);",
        "for (int target = 0; target < 3; target++) { }",
        "java.util.List<String> other = null; other.target();",
        "make().target(1);",
    ],
)
def test_a_method_nobody_can_reach_is_unused(tmp_path, body):
    assert "Cell.target" in unused_methods(tmp_path, body=body)


@pytest.mark.parametrize(
    ("member", "expected"),
    [
        # A wrapper with the name of what it wraps is not recursion.
        ("static int run() { return Aid.run(); } int z = run();", {"Aid.aided"}),
        ("int run() { return aid.run(); } Aid aid; int z = run();", {"Aid.aided"}),
        # Overloads are told apart by their number of arguments.
        (
            "private int walk(int n) { return walk(n, 1); }\n"
            "private int walk(int n, int m) { return n + m; }\n"
            "int z = walk(1) + Aid.run() + Aid.aided(1);",
            set(),
        ),
        (
            "private int walk(int n) { return n; }\n"
            "private int walk(int n, int m) { return n + m; }\n"
            "int z = walk(1) + Aid.run() + Aid.aided(1);",
            {"Main.walk"},
        ),
        (
            "private int walk(int n) { return walk(n - 1); }\n"
            "int z = Aid.run() + Aid.aided(1);",
            {"Main.walk"},
        ),
        (
            "private int sum(int n, int... more) { return n; }\n"
            "int z = sum(1) + sum(1, 2, 3) + Aid.run() + Aid.aided(1);",
            set(),
        ),
        # Static imports and inherited methods have no receiver either.
        ("int z = aided(1) + Aid.run();", set()),
        (
            "static abstract class Base { void run() { step(); } void step() { } }\n"
            "static class Kid extends Base { void step() { System.out.println(1); } }\n"
            "Object o = new Kid(); int z = aided(1) + Aid.run(); { new Kid().run(); }",
            set(),
        ),
        (
            "static class Base { int calc() { return 1; } }\n"
            "static class Kid extends Base { int calc() { return super.calc(); } }\n"
            "int z = new Kid().calc() + aided(1) + Aid.run();",
            set(),
        ),
        ("Object o = new Aid() { int z = aided(1) + run(); };", set()),
        # The body of ``new Base() { ... }`` overrides and calls like a subclass.
        (
            "static abstract class Base { void run() { step(); } void step() { } }\n"
            "static Base kid = new Base() { void step() { help(); } void help() { } };\n"
            "int z = aided(1) + Aid.run(); { kid.run(); }",
            set(),
        ),
        (
            "Object o = new Object() { int go() { return aid(); } }.go();\n"
            "private static int aid() { return aided(1) + Aid.run(); }",
            set(),
        ),
        # The nearest variable of a name decides its type.
        (
            "Aid c; void go(Cell[] many) { var c = many[0]; c.target(); }\n"
            "{ go(cells); } int z = aided(1) + Aid.run();",
            set(),
        ),
    ],
)
def test_which_method_a_call_runs(tmp_path, member, expected):
    aid = (
        "package app;\nclass Aid {\n"
        "  static int aided(int n) { return 1; }\n"
        "  static int run() { return 1; }\n}\n"
    )
    files = {
        "Aid": aid,
        "Main": "package app;\nimport static app.Aid.aided;\n"
        + (MAIN % (member, "")).split("\n", 1)[1],
    }
    found = unused_methods(tmp_path, **files)
    assert found - {"Cell.target", "Cell.idle", "Other.target"} == expected


@pytest.mark.parametrize(
    ("annotation", "kept"),
    [
        ("@dagger.Provides", True),
        ("@Subscribe", True),
        ("@OurOwnHook(priority = 3)", True),
        ("@Deprecated", False),
        ("@javax.annotation.Nullable", False),
        ('@SuppressWarnings("unused")', False),
        ("@Transactional", False),
    ],
)
def test_an_annotation_names_a_caller_unless_it_only_describes(
    tmp_path, annotation, kept
):
    member = f"{annotation} private Object hook() {{ return null; }}"
    assert ("Main.hook" not in unused_methods(tmp_path, member=member)) is kept


@pytest.mark.parametrize(
    "text",
    [
        '@org.junit.MethodSource("cases") void each(int n) { }',
        '@org.junit.MethodSource("app.Main#cases") void each(int n) { }',
        'Object o = Main.class.getDeclaredMethod("cases");',
    ],
)
def test_a_method_named_in_text_for_reflection_is_used(tmp_path, text):
    member = text + " private static int cases() { return 1; }"
    assert "Main.cases" not in unused_methods(tmp_path, member=member)


def test_a_private_method_is_only_called_from_its_own_file(tmp_path):
    secret = (
        "package app;\nclass Vault {\n  private void open() { }\n"
        "  static Object make() { return new Vault(); }\n}\n"
    )
    body = "Vault.make(); Object box = null; unknown(box).open();"
    assert "Vault.open" in unused_methods(tmp_path, body=body, Vault=secret)


def unused_next_to_main(tmp_path, main, more):
    """Unused methods, where every ``Name`` in ``more`` has an ``idle`` one."""
    classes = {
        f"{head.split()[0]}.java": (
            f"package app;\nclass {head} {{\n  {body}\n"
            "  void idle() { System.out.println(0); }\n}\n"
        )
        for head, body in more.items()
    }
    source = f"package app;\npublic class Main {main}\n"
    found = unused(tmp_path, {**classes, "Main.java": source})
    idle = {f"{head.split()[0]}.idle" for head in more}
    assert idle <= found
    return {name for name in found - idle if "." in name}


START = "public static void main(String[] args) throws Exception { new Main().go(null); }"
NODE = "void shut() { System.out.println(1); }"
EDGE = "void open() { System.out.println(2); }"


@pytest.mark.parametrize(
    "main",
    [
        "{ static <Item extends Node> void go(Item a) { a.shut(); }"
        " public static void main(String[] args) { go(new Node()); } }",
        "<NodeT extends Node> { NodeT held; void go(NodeT a) { held = a; held.shut(); } "
        + START
        + " }",
        "{ <Item extends Node> void go(Object o) { ((Item) o).shut(); } " + START + " }",
    ],
)
def test_a_type_parameter_stands_for_the_class_it_is_bound_to(tmp_path, main):
    assert unused_next_to_main(tmp_path, main, {"Node": NODE}) == set()


@pytest.mark.parametrize(
    "body",
    [
        "for (int i = 0; i < 2; i++) { Edge it = new Edge(); it.open(); } it.shut();",
        "for (Edge it : new Edge[1]) { it.open(); } it.shut();",
        "it.shut(); Edge it = new Edge(); it.open();",
        "try (Edge it = new Edge()) { it.open(); } finally { it.shut(); }",
        "try (Edge it = new Edge()) { it.open(); } catch (Exception e) { it.shut(); }",
        "if (o instanceof Edge it) { it.open(); } else { it.shut(); }",
        "if (!(o instanceof Edge it)) { it.shut(); return; } it.open();",
        "switch (o) { case Edge it -> it.open(); default -> it.shut(); }",
        "it.shut(); new Object() { Edge it = new Edge(); void run() { it.open(); } }.run();",
        "it.shut(); new Object() { Edge it = new Edge(); void run() { this.it.open(); } }.run();",
    ],
)
@pytest.mark.parametrize("inherited", [False, True])
def test_a_local_hides_a_field_only_where_it_can_be_seen(tmp_path, body, inherited):
    field = "Node it = new Node();"
    more = {"Node": NODE, "Edge implements AutoCloseable": EDGE + " public void close() { }"}
    if inherited:
        more["Holder"] = field
    head = "extends Holder {" if inherited else f"{{ {field}"
    main = f"{head} void go(Object o) throws Exception {{ {body} }} {START} }}"
    assert unused_next_to_main(tmp_path, main, more) == set()


def test_a_local_still_hides_a_field_in_its_own_block(tmp_path):
    main = "{ Node it = new Node(); void go(Object o) { Edge it = new Edge(); it.open(); } "
    found = unused_next_to_main(
        tmp_path, main + START + " }", {"Node": NODE, "Edge": EDGE + " " + NODE}
    )
    assert found == {"Node.shut", "Edge.shut"}


@pytest.mark.parametrize("body", ["item.open();", "{ item.open(); }"])
def test_enhanced_for_evaluates_the_iterable_before_binding_the_item(tmp_path, body):
    main = (
        "{ Catalog item = new Catalog(); void go(Object o) { "
        f"for (Item item : item.entries()) {body} }} {START} }}"
    )
    classes = {
        "Catalog": "Item[] entries() { return new Item[0]; } void open() { }",
        "Item": "void open() { } Item[] entries() { return new Item[0]; }",
    }
    assert unused_next_to_main(tmp_path, main, classes) == {"Catalog.open", "Item.entries"}


@pytest.mark.parametrize(
    ("leaf", "call"),
    [
        ("", "leaf.shut();"),
        ("", "new Leaf().shut();"),
        ("void use() { super.shut(); }", "leaf.use();"),
        ("void use() { shut(); }", "leaf.use();"),
    ],
)
@pytest.mark.parametrize("parent", ["Mid", "LeafRecord"])
def test_a_class_between_that_no_java_file_shows_passes_methods_on(
    tmp_path, leaf, call, parent
):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "Mid.kt").write_text(
        "package app\nopen class Mid : Node()\n", encoding="utf-8"
    )
    more = {"Node": NODE, "Other extends Node": "", "Edge": EDGE}
    main = (
        f"{{ static class Leaf extends {parent} {{ {leaf} }}\n"
        "public static void main(String[] args) { Leaf leaf = new Leaf();"
        f" {call} System.out.println(leaf); new Other(); new Edge(); new Main().shut(); }}\n"
        "private void shut() { System.out.println(3); } }"
    )
    assert unused_next_to_main(tmp_path, main, more) == {"Edge.open"}


def test_a_call_on_a_class_shown_in_full_stays_with_that_class(tmp_path):
    main = "{ static class Leaf extends Other { } void go(Leaf leaf) { leaf.shut(); new Node(); } "
    more = {"Node": NODE, "Other": NODE}
    assert unused_next_to_main(tmp_path, main + START + " }", more) == {"Node.shut"}


@pytest.mark.parametrize(
    ("imported", "call"), [("", "Theme.Dark.css();"), ("import static app.Theme.Dark;", "Dark.css();")]
)
def test_a_constant_can_have_the_name_of_a_class(tmp_path, imported, call):
    theme = (
        "package app;\nenum Theme {\n  Light, Dark;\n"
        "  void css() { System.out.println(1); }\n  void idle() { System.out.println(0); }\n}\n"
    )
    dark = "package app;\nclass Dark {\n  void hex() { System.out.println(2); }\n}\n"
    main = (
        f"package app;\n{imported}\npublic class Main {{\n"
        f"  public static void main(String[] args) {{ {call} new Dark(); }}\n}}\n"
    )
    files = {"Theme.java": theme, "Dark.java": dark, "Main.java": main}
    assert unused(tmp_path, files) == {"Theme.idle", "Dark.hex"}


@pytest.mark.parametrize(
    ("head", "body", "call"),
    [
        ("class Node", "", "new Node() { @Override void draw() { super.shut(); } }.draw();"),
        ("enum Node", "ONE { @Override void draw() { super.shut(); } };", "Node.ONE.draw();"),
    ],
)
def test_super_in_an_unnamed_class_is_the_class_it_is_made_from(
    tmp_path, head, body, call
):
    node = (
        f"package app;\n{head} {{\n  {body}\n  void draw() {{ System.out.println(5); }}\n"
        f"  {NODE}\n  void idle() {{ System.out.println(0); }}\n}}\n"
    )
    main = (
        "package app;\npublic class Main {\n"
        f"  public static void main(String[] args) {{ {call} }}\n}}\n"
    )
    assert unused(tmp_path, {"Node.java": node, "Main.java": main}) == {"Node.idle"}


def unused_beside_money(tmp_path, main, imported="", package="app"):
    """What is reported when ``main`` uses ``MoneyImpl``, which no file declares."""
    money = (
        f"package {package};\npublic abstract class Money {{\n"
        "  int dollars() { return 1; }\n  int cents() { return 2; }\n}\n"
    )
    files = {
        "Money.java": money,
        "Main.java": f"package {package};\n{imported}\npublic class Main {main}\n",
    }
    return unused(tmp_path, files)


@pytest.mark.parametrize(
    "main",
    [
        "{ void go(Object o) { MoneyImpl m = null; m.dollars(); } " + START + " }",
        "{ MoneyImpl m; void go(Object o) { m.dollars(); } " + START + " }",
        "{ MoneyImpl m; void go(Object o) { this.m.dollars(); } " + START + " }",
        "{ void go(MoneyImpl m) { m.dollars(); } " + START + " }",
        "{ void go(Object o) { new MoneyImpl().dollars(); } " + START + " }",
        "{ void go(Object o) { ((MoneyImpl) o).dollars(); } " + START + " }",
        "{ void go(MoneyImpl<String> m) { m.dollars(); } " + START + " }",
        "{ void go(Made.Money_ m) { m.dollars(); } " + START + " }",
        "{ void go(Made.Record m) { m.dollars(); } " + START + " }",
        "{ void go(Made<String>.Record m) { m.dollars(); } " + START + " }",
        "{ void go(app.made.MoneyImpl m) { m.dollars(); } " + START + " }",
        "{ java.util.function.ToIntFunction<MoneyImpl> f = MoneyImpl::dollars; "
        + START.replace("new Main().go(null);", "new Main();")
        + " }",
        "{ static class Own extends MoneyImpl { } void go(MoneyImpl m) { m.dollars();"
        " new Own(); } " + START + " }",
    ],
)
def test_a_type_no_file_shows_can_inherit_a_project_method(tmp_path, main):
    assert unused_beside_money(tmp_path, main) == {"Money.cents"}


@pytest.mark.parametrize(
    ("package", "imported"),
    [
        ("app", "import app.made.MoneyImpl;"),
        ("com.shop.web", "import com.shop.web.made.MoneyImpl;"),
        ("com.shop.web", "import com.shop.made.MoneyImpl;"),
        ("com.shop.web", "import org.other.*;"),
        ("com.shop.web", "import static org.other.Made.MoneyImpl;"),
    ],
)
def test_an_import_that_can_be_a_generated_class_settles_nothing(
    tmp_path, package, imported
):
    main = "{ void go(MoneyImpl m) { m.dollars(); } " + START + " }"
    found = unused_beside_money(tmp_path, main, imported, package)
    assert found == {"Money.cents"}


@pytest.mark.parametrize(
    ("imported", "type_name"),
    [
        ("import java.util.List;", "List"),
        ("import java.util.List;", "List<String>"),
        ("import java.util.Map;", "Map.Entry<String, String>"),
        ("import org.other.Wallet;", "Wallet"),
        ("", "java.util.List<String>"),
        ("", "String"),
        ("", "Iterable<String>"),
    ],
)
def test_a_call_on_a_library_type_does_not_reach_a_project_method(
    tmp_path, imported, type_name
):
    main = f"{{ void go({type_name} m) {{ m.dollars(); }} {START} }}"
    found = unused_beside_money(tmp_path, main, imported, "com.shop.web")
    assert found == {"Money.dollars", "Money.cents"}


@pytest.mark.parametrize("package", ["app /* a:b */", "app./* a:b */web"])
def test_a_comment_in_the_package_line_is_harmless(tmp_path, package):
    main = "{ void go(MoneyImpl m) { m.dollars(); } " + START + " }"
    assert unused_beside_money(tmp_path, main, package=package) == {"Money.cents"}
