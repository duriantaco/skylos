"""Every position C# code can name a type in, and who runs an inherited method."""

import pytest

from test.test_csharp_member_values import unused

BODIES = {
    "is": "object o = null; System.Console.Write(o is A);",
    "is not": "object o = null; System.Console.Write(o is not A);",
    "is name": "object o = null; if (o is A a) { System.Console.Write(a); }",
    "is or": "object o = null; System.Console.Write(o is string or A);",
    "as": "object o = null; System.Console.Write(o as A);",
    "typeof": "System.Console.Write(typeof(A));",
    "cast": "object o = null; System.Console.Write((A)o);",
    "default": "System.Console.Write(default(A));",
    "nameof": "System.Console.Write(nameof(A));",
    "sizeof": "System.Console.Write(sizeof(A));",
    "new array": "System.Console.Write(new A[3]);",
    "array of": "A[] x = null; System.Console.Write(x);",
    "nullable local": "A? x = null; System.Console.Write(x);",
    "case": "object o = null; switch (o) { case A a: break; }",
    "case bare": "object o = null; switch (o) { case A: break; }",
    "switch arm": "object o = null; var n = o switch { A => 1, _ => 2 };",
    "switch arm name": "object o = null; var n = o switch { A a => 1, _ => 2 };",
    "property pattern": "object o = null; System.Console.Write(o is A { });",
    "catch": "try { } catch (A) { }",
    "catch name": "try { } catch (A e) { System.Console.Write(e); }",
    "out": 'int.TryParse("1", out A n);',
    "foreach": "foreach (A a in new object[0]) { System.Console.Write(a); }",
    "generic call": "System.Array.Empty<A>();",
    "nested generic": "System.Collections.Generic.Dictionary<string, System.Collections.Generic.List<A>> d = null; System.Console.Write(d);",
    "tuple local": "(A left, int right) t = (null, 1); System.Console.Write(t);",
    "lambda param": "System.Action<object> f = (A a) => { }; f(null);",
    "new()": "A a = new(); System.Console.Write(a);",
    "new init": "System.Console.Write(new A { });",
    "new call": "System.Console.Write(new A());",
    "qualified": "System.Console.Write(new App.A());",
    "global": "System.Console.Write(typeof(global::App.A));",
    "local fn": "A F() { return null; } F();",
    "stackalloc": "System.Span<A> s = stackalloc A[3];",
}

MEMBERS = {
    "field": "static A f;",
    "generic field": "static System.Collections.Generic.Dictionary<string, A> f;",
    "property": "static A P { get; set; }",
    "generic property": "static System.Collections.Generic.Dictionary<string, A> P { get; set; }",
    "method param": "static void M(A a) { }",
    "method param 2": "static void M(int n, System.Collections.Generic.Dictionary<string, A> a) { }",
    "return": "static A M() { return null; }",
    "constraint": "static void M<T>() where T : A { }",
    "two constraints": "static void M<T>() where T : class, A { }",
    "delegate": "delegate A H(int n);",
    "delegate param": "delegate void H(A a);",
    "event": "static event System.Action<A> E;",
    "indexer": "A this[int n] { get { return null; } }",
    "operator": "public static A operator +(Program a, Program b) { return null; }",
    "abstract": "interface I { A Get(); }",
    "abstract param": "interface I { void Get(A a); }",
    "base": "class Z : A { }",
    "generic base": "class Z : System.Collections.Generic.List<A> { }",
    "class constraint": "class Z<T> where T : A { }",
    "record param": "record Z(A a);",
    "primary ctor": "class Z(A a) { }",
    "nullable return": "static A? M() { return null; }",
    "array param": "static void M(params A[] a) { }",
    "ctor param": "Program(A a) { }",
    "explicit": "void I.M(A a) { }",
    "tuple return": "static (A a, int n) M() { return default; }",
}

TYPES = "namespace App;\ninternal class A { }\ninternal class U { }\n"


def unused_types(tmp_path, member="", body=""):
    program = (
        "namespace App;\npublic class Program { "
        + member
        + " public static void Main() { "
        + body
        + " } }\n"
    )
    found = unused(tmp_path, {"Lib.cs": TYPES, "Program.cs": program})
    return found & {"A", "U"}


@pytest.mark.parametrize("position", BODIES)
def test_a_type_named_in_a_statement_is_used(tmp_path, position):
    assert unused_types(tmp_path, body=BODIES[position]) == {"U"}


@pytest.mark.parametrize("position", MEMBERS)
def test_a_type_named_in_a_declaration_is_used(tmp_path, position):
    assert unused_types(tmp_path, member=MEMBERS[position]) == {"U"}


@pytest.mark.parametrize(
    ("member", "body"),
    [
        ("", 'System.Console.Write("A");'),
        ("", "/* A */"),
        ("enum Kind { A, U }", "System.Console.Write(Kind.A);"),
        ("class Box { internal int A; }", "System.Console.Write(new Box { A = 1 });"),
        ("static int A { get; set; }", "System.Console.Write(Program.A);"),
        ("static void Take(int A) { }", "Take(A: 1);"),
        ("static int A() { return 1; }", "System.Console.Write(A());"),
        ("", "var A = 1; System.Console.Write(A);"),
    ],
)
def test_the_same_name_for_something_else_is_not_the_type(tmp_path, member, body):
    assert unused_types(tmp_path, member=member, body=body) == {"A", "U"}


LOOKUP = [
    (
        "template hook (base calls, child overrides)",
        "abstract class B { internal void Run() { Hook(1); } internal virtual void Hook(int n) { } }\nclass D : B { internal override void Hook(int n) { System.Console.Write(n); } }",
        "new D().Run();",
        set(),
    ),
    (
        "template hook, other file style this.",
        "abstract class B { internal void Run() { this.Hook(1); } internal abstract void Hook(int n); }\nclass D : B { internal override void Hook(int n) { System.Console.Write(n); } }",
        "new D().Run();",
        set(),
    ),
    (
        "child calls inherited helper",
        "class B { internal int Help(int n) { return n; } }\nclass D : B { internal int Go() { return Help(1); } }",
        "new D().Go();",
        set(),
    ),
    (
        "base. call",
        "class B { internal virtual int Help(int n) { return n; } }\nclass D : B { internal override int Help(int n) { return base.Help(n) + 1; } }",
        "System.Console.Write(new D().Help(1));",
        set(),
    ),
    (
        "explicit interface",
        "interface I { void Go(int n); }\nclass D : I { void I.Go(int n) { Step(n); } void Step(int n) { System.Console.Write(n); } }",
        "((I)new D()).Go(1);",
        set(),
    ),
    (
        "property get calls",
        "class D { internal int Value { get { return Calc(); } } int Calc() { return 1; } internal int Other => Calc2(); int Calc2() { return 2; } }",
        "System.Console.Write(new D().Value + new D().Other);",
        set(),
    ),
    (
        "indexer/operator/finalizer",
        "class D { internal int this[int i] { get { return At(i); } } int At(int i) { return i; } public static D operator +(D a, D b) { Join(); return a; } static void Join() { } ~D() { Free(); } void Free() { } }",
        "System.Console.Write((new D() + new D())[0]);",
        set(),
    ),
    (
        "ctor chain",
        "class D { internal D() : this(Seed()) { } internal D(int n) { System.Console.Write(n); } static int Seed() { return 1; } }",
        "new D();",
        set(),
    ),
    (
        "ctor base call",
        "class B { internal B(int n) { } }\nclass D : B { internal D() : base(Seed()) { } static int Seed() { return 1; } }",
        "new D();",
        set(),
    ),
    (
        "field init",
        "class D { static int n = Make(); static int Make() { return 1; } internal static int N() { return n; } }",
        "D.N();",
        set(),
    ),
    (
        "local function",
        "class D { internal static int N() { return Inner(); int Inner() { return Deep(); } } static int Deep() { return 1; } }",
        "D.N();",
        set(),
    ),
    (
        "static using",
        "static class D { internal static int N() { return 1; } }",
        "System.Console.Write(N());",
        set(),
    ),
    (
        "generic class method",
        "class D<T> { internal int N(T t) { return 1; } }",
        "new D<int>().N(1);",
        set(),
    ),
    (
        "optional + named args",
        "class D { internal static int N(int a, int b = 1, params int[] c) { return a; } }",
        "D.N(b: 1, a: 2);",
        set(),
    ),
    (
        "extension on this",
        "static class E { internal static int Twice(this int n) { return n * 2; } internal static int Idle(this int n) { return n; } }",
        "System.Console.Write(3.Twice() + 4.Twice());",
        {"E.Idle"},
    ),
    (
        "recursion only",
        "class D { static int Walk(int n) { return n == 0 ? 0 : Walk(n - 1); } internal static int Ok() { return 1; } }",
        "D.Ok();",
        {"D.Walk"},
    ),
    (
        "recursion + call",
        "class D { static int Walk(int n) { return n == 0 ? 0 : Walk(n - 1); } internal static int Ok() { return Walk(3); } }",
        "D.Ok();",
        set(),
    ),
    (
        "overload chain",
        "class D { static int Walk(int n) { return Walk(n, 1); } static int Walk(int n, int m) { return n + m; } internal static int Ok() { return Walk(3); } }",
        "D.Ok();",
        set(),
    ),
    (
        "same-arity overloads",
        "class D { static int Walk(int n) { return Walk(n.ToString()); } static int Walk(string s) { return s.Length; } internal static int Ok() { return Walk(3); } }",
        "D.Ok();",
        set(),
    ),
    (
        "verbatim id",
        "class D { internal static int @event() { return 1; } }",
        "D.@event();",
        set(),
    ),
    (
        "dispose pattern",
        "class D : System.IDisposable { public void Dispose() { Close(); } void Close() { } }",
        "using (var d = new D()) { }",
        set(),
    ),
    (
        "using static other",
        "static class Util { internal static int Clamp(int n) { return n; } }\nclass D { internal int Go(int n) { return Util.Clamp(n); } }",
        "new D().Go(1);",
        set(),
    ),
    (
        "own param name",
        "class D { static int Walk(int Walk) { return Walk; } internal static int Ok() { return 1; } }",
        "D.Ok();",
        {"D.Walk"},
    ),
    (
        "switch arm",
        "class D { static int A() { return 1; } static int B() { return 2; } internal static int Ok(int n) => n switch { 0 => A(), _ => B() }; }",
        "D.Ok(1);",
        set(),
    ),
    (
        "record",
        "record D(int N) { internal int Twice() { return N * 2; } internal int Idle() { return N; } }",
        "System.Console.Write(new D(1).Twice());",
        {"D.Idle"},
    ),
    (
        "target-typed new",
        "class D { internal int Go() { return 1; } }",
        "D d = new(); d.Go();",
        set(),
    ),
    (
        "async await",
        "class D { internal static async System.Threading.Tasks.Task<int> Load() { return await Fetch(); } static async System.Threading.Tasks.Task<int> Fetch() { return 1; } }",
        "D.Load().Wait();",
        set(),
    ),
    (
        "tuple deconstruct",
        "class D { static (int a, int b) Pair() { return (1, 2); } internal static int Ok() { var (a, b) = Pair(); return a + b; } }",
        "D.Ok();",
        set(),
    ),
    (
        "Dictionary of methods",
        'class D { static int A(int n) { return n; } static int B(int n) { return n; } static readonly System.Collections.Generic.Dictionary<string, System.Func<int, int>> Map = new() { ["a"] = A, { "b", B } }; internal static int Ok() { return Map["a"](1); } }',
        "D.Ok();",
        set(),
    ),
]


@pytest.mark.parametrize(
    ("library", "body", "expected"),
    [case[1:] for case in LOOKUP],
    ids=[case[0] for case in LOOKUP],
)
def test_which_methods_a_call_can_run(tmp_path, library, body, expected):
    using = "using static App.D;\n" if body.endswith("(N());") else ""
    files = {
        "Lib.cs": f"namespace App;\n{library}\n",
        "Program.cs": f"{using}namespace App;\npublic class Program {{ public static void Main() {{ {body} }} }}\n",
    }
    assert unused(tmp_path, files) == expected


def test_recursion_into_an_overload_in_another_file_is_a_use(tmp_path):
    files = {
        "One.cs": "namespace App;\npartial class D { internal static int Walk(int n) { return Walk(n.ToString()); } }\n",
        "Two.cs": "namespace App;\npartial class D { static int Walk(string s) { return s.Length; } static int Spare() { return 1; } }\n",
        "Program.cs": "namespace App;\npublic class Program { public static void Main() { D.Walk(1); } }\n",
    }
    assert unused(tmp_path, files) == {"D.Spare"}


@pytest.mark.parametrize(
    "statement",
    [
        "if (args.Length > 0) Help(args);",
        "foreach (var item in args) Help(args);",
        "while (args.Length > 5) Help(args);",
        "for (var i = 0; i < 2; i++) Help(args);",
        "lock (args) Help(args);",
        "using (args as System.IDisposable) Help(args);",
        "if (args.Length > 9) { } else Help(args);",
    ],
)
def test_a_statement_outside_any_class_calls_and_does_not_declare(tmp_path, statement):
    source = (
        f"{statement}\n"
        "public partial class Program\n{\n"
        "    static void Help(string[] lines) { System.Console.WriteLine(lines); }\n"
        "    static void Idle(string[] lines) { System.Console.WriteLine(lines); }\n}\n"
    )
    assert unused(tmp_path, {"Program.cs": source}) == {"Program.Idle"}
