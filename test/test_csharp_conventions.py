"""Members that the compiler or ASP.NET Core calls without a reference."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from skylos.analyzer import analyze

WEB = '<Project Sdk="Microsoft.NET.Sdk.Web" />'


def _unused(root: Path, types: str, program: str) -> set[str]:
    for name, text in {
        "W.csproj": WEB,
        "Types.cs": types,
        "Program.cs": program,
    }.items():
        (root / name).write_text(text, encoding="utf-8")
    result = json.loads(analyze(str(root), grep_verify=False))
    return {
        item["full_name"]
        for category in ("unused_functions", "unused_classes")
        for item in result.get(category, [])
    }


CALLED = {
    "middleware": (
        "public class T { public T(RequestDelegate next) { } "
        "public Task InvokeAsync(HttpContext context, ISvc svc) => null; "
        "public void Dead() { } }",
        "app.UseMiddleware<T>();",
    ),
    "middleware by typeof": (
        "public class T { public Task Invoke(Microsoft.AspNetCore.Http.HttpContext c) => null; "
        "public void Dead() { } }",
        "app.UseMiddleware(typeof(T));",
    ),
    "internal middleware": (
        "internal class T { public Task InvokeAsync(HttpContext c) => null; "
        "public void Dead() { } }",
        "app.UseMiddleware<T>();",
    ),
    "startup": (
        "public class Startup { public void ConfigureServices(IServiceCollection s) { } "
        "public void ConfigureDevelopment(IWebHostEnvironment e, IApplicationBuilder app) { } "
        "public void ConfigureContainer(ContainerBuilder b) { } public void Dead() { } }",
        "builder.UseStartup<Startup>();",
    ),
    "bind": (
        "public class T { public static ValueTask<T> BindAsync(HttpContext c) => default; "
        "public void Dead() { } }",
        'app.MapGet("/", (T value) => 1);',
    ),
    "foreach": (
        "public class T { public E GetEnumerator() => new E(); public void Dead() { } } "
        "public struct E { public int Current => 1; public bool MoveNext() => false; }",
        "foreach (var item in new T()) { }",
    ),
    "await foreach": (
        "public class T { public E GetAsyncEnumerator(CancellationToken t = default) => new E(); "
        "public void Dead() { } } "
        "public class E { public int Current => 1; public ValueTask<bool> MoveNextAsync() => default; }",
        "await foreach (var item in new T()) { }",
    ),
    "deconstruct": (
        "public class T { public void Deconstruct(out int a, out int b) { a = b = 1; } "
        "public void Dead() { } }",
        "var (a, b) = new T();",
    ),
    "await": (
        "public class T { public TaskAwaiter GetAwaiter() => default; public void Dead() { } }",
        "await new T();",
    ),
    "using of a ref struct": (
        "public ref struct T { public void Dispose() { } public void Dead() { } }",
        "using var value = new T();",
    ),
    "should serialize": (
        "public class T { public int Id { get; set; } "
        "public bool ShouldSerializeId() => Id > 0; public void Dead() { } }",
        "Json.Write(new T());",
    ),
    "hook of generated code": (
        "public partial class T { [ObservableProperty] private string _name; "
        "partial void OnNameChanged(string value) { } private void Dead() { } }",
        "new T();",
    ),
    "conversion operators": (
        "public class T { public static implicit operator int(T t) => 1; "
        "public static explicit operator Other(T t) => null; public void Dead() { } } "
        "public class Other { }",
        "int number = new T(); var other = (Other)new T();",
    ),
}


@pytest.mark.parametrize("case", CALLED)
def test_members_called_by_convention_are_used(tmp_path: Path, case: str) -> None:
    types, program = CALLED[case]
    owner = "Startup" if case == "startup" else "T"

    assert _unused(tmp_path, types, program) == {f"{owner}.Dead"}


NOT_CALLED = {
    "invoke without a context": "public Task InvokeAsync(string name) => null;",
    "static invoke": "public static Task InvokeAsync(HttpContext context) => null;",
    "private invoke": "private Task InvokeAsync(HttpContext context) => null;",
    "context comes second": "public Task Invoke(string name, HttpContext context) => null;",
    "other method with a context": "public Task Handle(HttpContext context) => null;",
    "configure outside startup": "public void ConfigureServices(IServiceCollection s) { }",
    "enumerator with a parameter": "public E GetEnumerator(int start) => null;",
    "deconstruct without out": "public void Deconstruct(int a, int b) { }",
    "dispose of a class": "public void Dispose() { }",
    "serialize an unknown member": "public bool ShouldSerializeTotal() => true;",
    "instance bind": "public ValueTask<T> BindAsync(HttpContext context) => default;",
    "partial pair without a call": (
        "partial void Hook(int value); partial void Hook(int value) => Use(value); "
        "public static void Use(int value) { }"
    ),
}


@pytest.mark.parametrize("case", NOT_CALLED)
def test_lookalike_members_stay_reported(tmp_path: Path, case: str) -> None:
    kind = "partial class" if "partial" in NOT_CALLED[case] else "class"
    types = f"public {kind} T {{ {NOT_CALLED[case]} }}"

    unused = _unused(tmp_path, types, "new T();")

    assert len(unused) == 1


def test_middleware_that_no_one_adds_is_reported_as_a_class(tmp_path: Path) -> None:
    types = "public class T { public Task InvokeAsync(HttpContext context) => null; }"

    assert _unused(tmp_path, types, "app.Run();") == {"T"}
