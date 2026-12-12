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
