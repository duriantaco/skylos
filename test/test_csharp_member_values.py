"""C# methods used as values, and the code shapes that used to hide a use."""

import json
import logging

import pytest

from skylos.analyzer import analyze

PROGRAM = """using System;
using System.Linq;
using System.Collections.Generic;
namespace App;
public interface IStep { int Target(int v); }
public class Other { public int Target; public int Sum(int v) { return v; } }
public class Cell
{
    internal int Target(int v) { return v; }
    internal int Idle(int v) { return v; }
}
public class Program
{
    static event Func<int, int> Changed;
    static Cell Shared = new Cell();
    static Cell Prop => Shared;
    static Cell Make() { return new Cell(); }
    static T Get<T>() where T : new() { return new T(); }
    static bool TryGet(out Cell c) { c = Shared; return true; }
    static int Use(Func<int, int> f, int times = 1) { return f(times); }
    static int Go(Cell cell, Cell[] cells, object box, Other other)
    {
        %s
    }
    public static void Main()
    {
        Console.WriteLine(Go(Make(), null, Get<Cell>(), null) + Use(v => v));
        Console.WriteLine((TryGet(out var q) ? 1 : 0) + Prop.GetHashCode());
        Changed?.Invoke(1);
    }
}
"""


def unused(tmp_path, files, *, confidence=60):
    logging.disable(logging.CRITICAL)
    try:
        for name, source in files.items():
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(source, encoding="utf-8")
        result = json.loads(analyze(str(tmp_path), conf=confidence, grep_verify=True))
    finally:
        logging.disable(logging.NOTSET)
    return {
        item["full_name"].removeprefix("App.")
        for kind in ("unused_functions", "unused_classes", "unused_variables")
        for item in result[kind]
    }


@pytest.mark.parametrize(
    "body",
    [
        "Func<int, int> f = cell.Target; return f(1);",
        "Func<int, int> f = new Cell().Target; return f(1);",
        "Func<int, int> f = Make().Target; return f(1);",
        "Func<int, int> f = cells[0].Target; return f(1);",
        "Func<int, int> f = (cell).Target; return f(1);",
        "Func<int, int> f = cell!.Target; return f(1);",
        "return Use(cell.Target);",
        "return Use(new Cell().Target);",
        "return Use(Get<Cell>().Target);",
        "return Use(((Cell)box).Target);",
        "Changed += cell.Target; return 1;",
        "Changed += new Cell().Target; return 1;",
        "var f = new Func<int, int>(cell.Target); return f(1);",
        "var f = cells.Length > 0 ? new Cell().Target : cell.Target; return f(1);",
        "var fs = new Func<int, int>[] { new Cell().Target }; return fs[0](1);",
        "return cell?.Target(1) ?? 0;",
        "return nameof(Cell.Target).Length;",
        "var c = Make(); return c.Target(1);",
        "foreach (var c in cells) { c.Target(1); } return 1;",
        "return cells[0].Target(1);",
        "return (box as Cell).Target(1);",
        "if (box is Cell c) { return c.Target(1); } return 1;",
        "Func<Cell, int> f = c => c.Target(1); return f(Make());",
        "return cells.Select(c => c.Target(1)).Sum();",
        "dynamic d = box; return d.Target(1);",
    ],
)
def test_a_method_reached_through_an_object_is_used(tmp_path, body):
    assert unused(tmp_path, {"Program.cs": PROGRAM % body}) == {"Cell.Idle"}


@pytest.mark.parametrize(
    "body",
    [
        "return 1;",
        "return 1; // cell.Target",
        'return "cell.Target".Length;',
        "var Target = 1; return Target;",
        "return other.Target;",
        "return other.Target(1);",
        "other.Target = 2; return 1;",
    ],
)
def test_an_unrelated_target_does_not_keep_the_method(tmp_path, body):
    assert unused(tmp_path, {"Program.cs": PROGRAM % body}) == {
        "Cell.Idle",
        "Cell.Target",
    }


def test_a_base_typed_value_runs_overrides_and_inherited_methods(tmp_path):
    source = """namespace App;
abstract class Shape { internal abstract int Area(int n); internal int Scale(int n) { return n; } }
class Square : Shape { internal override int Area(int n) { return n; } }
class Wide : Square { internal override int Area(int n) { return n; } }
class Stone { internal int Area(int n) { return n; } }
public class Program
{
    static int Run(Shape shape, Wide wide) { System.Func<int, int> f = shape.Area, g = wide.Scale; return f(1) + g(1); }
    public static void Main() { Run(new Square(), new Wide()); new Stone().ToString(); }
}
"""
    assert unused(tmp_path, {"Program.cs": source}) == {"Stone.Area"}


@pytest.mark.parametrize(
    "value",
    [
        "(Func<int, int>)Target",
        "flag ? Target : null",
        "flag ? null : Target",
        "null ?? Target",
        "new Func<int, int>[] { Target, null }[0]",
        "new Func<int, int>[] { null, Target }[0]",
    ],
)
def test_a_bare_method_name_in_any_value_position_is_used(tmp_path, value):
    source = """using System;
namespace App;
public class Program
{
    static int Target(int v) { return v; }
    static int Idle(int v) { return v; }
    enum Kind { Target, Idle }
    static Func<int, int> Pick(bool flag) { return %s; }
    public static void Main() { Console.WriteLine(Pick(true) + " " + Kind.Target + Kind.Idle); }
}
"""
    assert unused(tmp_path, {"Program.cs": source % value}) == {"Program.Idle"}


def test_enum_members_do_not_keep_methods_of_the_same_name(tmp_path):
    source = """namespace App;
public class Program
{
    enum Kind { Target, Other }
    static int Target(int v) { return v; }
    static int Other(int v) { return v; }
    public static void Main() { System.Console.WriteLine(Kind.Target); }
}
"""
    assert {"Program.Target", "Program.Other"} <= unused(
        tmp_path, {"Program.cs": source}
    )


def test_arguments_spread_over_lines_are_uses_and_not_declarations(tmp_path):
    source = """using System;
using System.Collections.Generic;
namespace App;
public class Program
{
    private const string Path = "/events";
    private const string Spare = "/spare";
    private static int factor = int.Parse("3");
    private static bool Broken(Exception error) => error
        is ArgumentException
        or BadImageFormatException;
    private static string Send(string host, string path, Dictionary<string, string> extra)
    {
        return host + path + extra.Count;
    }
    private static Dictionary<string, List<int>> Load(int seed) { return new() { ["a"] = new() { seed } }; }
    private static readonly ISet<string> Names = new HashSet<string>()
    {
        "a",
    };
    public static void Main()
    {
        Send(
            "host",
            Path,
            extra: new Dictionary<string, string> { ["a"] = "b" });
        var scaled = from n in Load(1)["a"]
                     where n > 0
                     select factor;
        Console.WriteLine(Names.Count + string.Join(",", scaled) + Broken(null));
    }
}
"""
    assert unused(tmp_path, {"Program.cs": source}) == {"Program.Spare"}


def test_comparisons_are_still_separate_arguments(tmp_path):
    source = """namespace App;
public class Program
{
    static int Both(bool left, bool right) { return left && right ? 1 : 0; }
    static int One(bool left) { return left ? 1 : 0; }
    public static void Main() { int a = 1, b = 2, c = 3, d = 4; System.Console.WriteLine(Both(a < b, c > d)); }
}
"""
    assert unused(tmp_path, {"Program.cs": source}) == {"Program.One"}


def test_literals_and_directives_do_not_swallow_the_code_after_them(tmp_path):
    source = r'''namespace App;
public class Program
{
    #region Don't touch
    static string Folder() { return @"C:\temp\"; }
    static string Used() { return "used"; }
    static string Idle() { return "idle"; }
    #endregion
    public static void Main() { System.Console.WriteLine(Folder() + Used() + @"say ""hi"""); }
}
'''
    assert unused(tmp_path, {"Program.cs": source}) == {"Program.Idle"}


def test_generic_static_call_and_function_pointer_are_uses(tmp_path):
    source = """namespace App;
public unsafe class Program
{
    static T Get<T>() where T : new() { return new T(); }
    static T Spare<T>() where T : new() { return new T(); }
    static int Callback(int v) { return v; }
    static void Register(delegate*<int, int> f) { f(1); }
    public static void Main() { Register(&Callback); System.Console.WriteLine(Get<object>()); }
}
"""
    assert unused(tmp_path, {"Program.cs": source}) == {"Program.Spare"}


TEST_PROJECT = """<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net9.0</TargetFramework></PropertyGroup>
</Project>
"""


def test_a_runner_builds_the_classes_whose_methods_it_finds(tmp_path):
    source = """using Xunit;
namespace App;
public class AddTests { [Fact] public void Adds() { Assert.Equal(2, 1 + 1); } }
public abstract class StoreTests { [Fact] public void Saves() { Assert.True(true); } }
public class SqlStoreTests : StoreTests { }
public class Outer { public class InnerTests { [Theory] public void Runs() { } } }
public class Forgotten { public int Count() { return 1; } }
public class OldOnly { [System.Obsolete] public int Count() { return 1; } }
public class Program { public static void Main() { } }
"""
    found = unused(tmp_path, {"App.csproj": TEST_PROJECT, "Tests.cs": source})
    assert {name for name in found if "." not in name} == {"Forgotten", "OldOnly"}


def test_members_of_an_interface_are_public(tmp_path):
    source = """namespace App;
public interface IHost
{
    void Start() { Run(); }
    void Connect();
    private void Run() { }
    private void Spare() { }
}
"""
    assert unused(tmp_path, {"Host.cs": source}) == {"IHost.Spare"}
