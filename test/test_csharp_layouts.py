"""SQL and commands that C# code builds over several statements.

Each case is an action body and, after ``|``, more members of the controller.
"""

from __future__ import annotations

import pytest

from skylos.visitors.languages.csharp.danger import scan_danger

PROGRAM = """
using System; using System.Data; using System.Data.Common;
using System.Diagnostics; using System.IO; using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
namespace Shop;
public class ReportsController : ControllerBase
{
    private readonly DbConnection _db; private readonly IDbConnection _idb;
    private IDbCommand _cmd; private SqlCommand _sqlCmd;
    private Process _proc = new();
    [HttpGet] public IActionResult Get(string x, int n)
    {
%BODY%
        return Ok();
    }
%MEMBERS%
}
"""


def _rules(case: str) -> set[str]:
    body, _, members = case.partition("|")
    source = PROGRAM.replace("%BODY%", body).replace("%MEMBERS%", members)
    return {finding["rule_id"] for finding in scan_danger("R.cs", source)}


REPORTED = {
    "command text": (
        "SKY-D211",
        """var c = _db.CreateCommand();
c.CommandText = "SELECT " + x;""",
    ),
    "command text using": (
        "SKY-D211",
        """using (var c = _db.CreateCommand())
{
 c.CommandText = "SELECT " + x;
}""",
    ),
    "command text using decl": (
        "SKY-D211",
        """using var c = _db.CreateCommand();
c.CommandText = $"SELECT {x}";""",
    ),
    "command text await": (
        "SKY-D211",
        """await using var c = _db.CreateCommand();
c.CommandText = $"SELECT {x}";""",
    ),
    "command text idb": (
        "SKY-D211",
        """IDbCommand c = _idb.CreateCommand();
c.CommandText = $"SELECT {x}";""",
    ),
    "command text dbc": (
        "SKY-D211",
        """DbCommand c = _idb.CreateCommand();
c.CommandText = $"SELECT {x}";""",
    ),
    "command text split": (
        "SKY-D211",
        """DbCommand c;
c = _db.CreateCommand();
c.CommandText = $"SELECT {x}";""",
    ),
    "command text var": (
        "SKY-D211",
        """var sql = "SELECT " + x;
var c = _db.CreateCommand();
c.CommandText = sql;""",
    ),
    "command text plus": (
        "SKY-D211",
        """var c = _db.CreateCommand();
c.CommandText = "SELECT ";
c.CommandText += x;""",
    ),
    "command text field": ("SKY-D211", """_cmd.CommandText = "SELECT " + x;"""),
    "command text field2": ("SKY-D211", """_sqlCmd.CommandText = "SELECT " + x;"""),
    "command text field3": (
        "SKY-D211",
        """this._sqlCmd.CommandText = "SELECT " + x;""",
    ),
    "command text param": (
        "SKY-D211",
        """Fill(_db.CreateCommand(), x);|void Fill(IDbCommand c, string v) { c.CommandText = "SELECT " + v; }""",
    ),
    "command text init": (
        "SKY-D211",
        """using var c = new SqlCommand { Connection = null, CommandText = "SELECT " + x };""",
    ),
    "command text init ml": (
        "SKY-D211",
        """using var c = new SqlCommand
{
 Connection = null,
 CommandText = "SELECT " + x
};""",
    ),
    "start info init": (
        "SKY-D212",
        """var p = new ProcessStartInfo { FileName = "sh", Arguments = "-c " + x };""",
    ),
    "start info init ml": (
        "SKY-D212",
        """var p = new ProcessStartInfo
{
 FileName = "sh",
 Arguments = "-c " + x
};""",
    ),
    "start info init paren": (
        "SKY-D212",
        """var p = new ProcessStartInfo() { FileName = "sh", Arguments = "-c " + x };""",
    ),
    "start info init args": (
        "SKY-D212",
        """var p = new ProcessStartInfo("sh") { Arguments = "-c " + x };""",
    ),
    "start info init args2": (
        "SKY-D212",
        """var p = new ProcessStartInfo("sh", "-c") { UseShellExecute = false, FileName = x };""",
    ),
    "start info start": (
        "SKY-D212",
        """Process.Start(new ProcessStartInfo { FileName = "sh", Arguments = "-c " + x });""",
    ),
    "start info start ml": (
        "SKY-D212",
        """Process.Start(new ProcessStartInfo
{
 FileName = "sh",
 Arguments = "-c " + x
});""",
    ),
    "start info tt": (
        "SKY-D212",
        """ProcessStartInfo p = new() { FileName = "sh", Arguments = "-c " + x };""",
    ),
    "start info tt2": (
        "SKY-D212",
        "ProcessStartInfo p = new ProcessStartInfo { FileName = x };",
    ),
    "start info process": (
        "SKY-D212",
        """var p = new Process { StartInfo = new ProcessStartInfo { FileName = "sh", Arguments = "-c " + x } };""",
    ),
    "start info process ml": (
        "SKY-D212",
        """var p = new Process
{
 StartInfo = new ProcessStartInfo
 {
  FileName = "sh",
  Arguments = "-c " + x
 }
};""",
    ),
    "start info process paren": (
        "SKY-D212",
        """using (var p = new Process() { StartInfo = new ProcessStartInfo("sh", "-c " + x) }) { p.Start(); }""",
    ),
    "start info process nested init": (
        "SKY-D212",
        """var p = new Process { StartInfo = { FileName = "sh", Arguments = "-c " + x } };""",
    ),
    "start info process prop": (
        "SKY-D212",
        """var p = new Process();
p.StartInfo.FileName = x;
p.Start();""",
    ),
    "start info process prop new": (
        "SKY-D212",
        """var p = new Process();
p.StartInfo = new ProcessStartInfo { FileName = x };
p.Start();""",
    ),
    "start info field": ("SKY-D212", """_proc.StartInfo.Arguments = "-c " + x;"""),
    "start info return": (
        "SKY-D212",
        """Process.Start(Make(x));|ProcessStartInfo Make(string v) { return new ProcessStartInfo { FileName = "sh", Arguments = "-c " + v }; }""",
    ),
    "start info return arrow": (
        "SKY-D212",
        """Process.Start(Make(x));|ProcessStartInfo Make(string v) => new ProcessStartInfo { FileName = "sh", Arguments = "-c " + v };""",
    ),
    "start info return arrow tt": (
        "SKY-D212",
        """Process.Start(Make(x));|ProcessStartInfo Make(string v) => new() { FileName = "sh", Arguments = "-c " + v };""",
    ),
    "start info with lambda": (
        "SKY-D212",
        """var p = new ProcessStartInfo { FileName = "sh", Arguments = string.Join(" ", new[] { "-c", x }) };""",
    ),
    "start info interp": (
        "SKY-D212",
        """var p = new ProcessStartInfo { FileName = "sh", Arguments = $"-c \\"{x}\\"" };""",
    ),
    "start info sys": (
        "SKY-D212",
        """var p = new System.Diagnostics.ProcessStartInfo { FileName = "sh", Arguments = $"-c \\"{x}\\"" };""",
    ),
    "private one varying": (
        "SKY-D211",
        """Check("a", "b");
Check("a", x);|private void Check(string t, string col) { using var c = _db.CreateCommand(); c.CommandText = $"SELECT {col} FROM {t}"; }""",
    ),
    "public fixed here": (
        "SKY-D211",
        """Check("a", "b");|public void Check(string t, string col) { using var c = _db.CreateCommand(); c.CommandText = $"SELECT {col} FROM {t}"; }""",
    ),
    "default access fixed here": (
        "SKY-D211",
        """Check("a", "b");|internal void Check(string t, string col) { using var c = _db.CreateCommand(); c.CommandText = $"SELECT {col} FROM {t}"; }""",
    ),
    "method group": (
        "SKY-D211",
        """Check("a", "b");
names.ForEach(Check2);|private void Check(string t, string col) { using var c = _db.CreateCommand(); c.CommandText = $"SELECT {col} FROM {t}"; }  private Action<string,string> F => Check;""",
    ),
    "unknown value": (
        "SKY-D211",
        """Check("a", _idb.Database);|private void Check(string t, string col) { using var c = _db.CreateCommand(); c.CommandText = $"SELECT {col} FROM {t}"; }""",
    ),
    "in property": (
        "SKY-D211",
        """Check("a", "b");|private void Check(string t, string col) { using var c = _db.CreateCommand(); c.CommandText = $"SELECT {col} FROM {t}"; } public string P { set { Check("a", value); } }""",
    ),
    "overload": (
        "SKY-D211",
        """Check("a", "b");
Check(x);|private void Check(string t, string col) { using var c = _db.CreateCommand(); c.CommandText = $"SELECT {col} FROM {t}"; } private void Check(string t) { Check("a", t); }""",
    ),
    "named swapped": (
        "SKY-D211",
        """Check(col: x, t: "a");|private void Check(string t, string col) { using var c = _db.CreateCommand(); c.CommandText = $"SELECT {col} FROM t"; }""",
    ),
    "reassigned inside": (
        "SKY-D211",
        """Check("a", "b");|private void Check(string t, string col) { col = Request.Query["a"]; using var c = _db.CreateCommand(); c.CommandText = $"SELECT {col} FROM {t}"; }""",
    ),
    "never called": (
        "SKY-D211",
        """return Ok();|private void Check(string t, string col) { using var c = _db.CreateCommand(); c.CommandText = $"SELECT {col} FROM {t}"; }""",
    ),
    "command by full name": (
        "SKY-D211",
        'var c = new Microsoft.Data.SqlClient.SqlCommand("SELECT " + x);',
    ),
    "adapter by full name": (
        "SKY-D211",
        'var a = new System.Data.SqlClient.SqlDataAdapter("SELECT " + x, _c);',
    ),
    "request by full name": (
        "SKY-D216",
        "var r = new System.Net.Http.HttpRequestMessage(HttpMethod.Get, x);",
    ),
}


@pytest.mark.parametrize("case", REPORTED)
def test_request_text_is_found_in_every_layout(case: str) -> None:
    rule, code = REPORTED[case]

    assert rule in _rules(code)


QUIET = {
    "start info arglist safe": """var p = new ProcessStartInfo("git");
p.ArgumentList.Add("log");
p.ArgumentList.Add(x);
Process.Start(p);""",
    "safe int": """var p = new ProcessStartInfo { FileName = "sh", Arguments = "-c " + n };""",
    "param": """var c = _db.CreateCommand();
c.CommandText = "SELECT @p";
c.Parameters.Add(x);""",
    "const": """var sql = "SELECT " + "a";
var c = _db.CreateCommand();
c.CommandText = sql;""",
    "allow": """if (x != "a" && x != "b") return BadRequest();
var c = _db.CreateCommand();
c.CommandText = "SELECT " + x;""",
    "int": """var c = _db.CreateCommand();
c.CommandText = "SELECT " + n;""",
    "local fixed": """Check("a", "b");
Check("a", "c");
static void Check(string t, string col) { using var c = _db.CreateCommand(); c.CommandText = $"SELECT {col} FROM {t}"; }""",
    "private fixed": """Check("a", col: "b");|private void Check(string t, string col) { using var c = _db.CreateCommand(); c.CommandText = $"SELECT {col} FROM {t}"; }""",
    "private ctor fixed": """Check("a", "b");|private void Check(string t, string col) { using var c = new SqlCommand($"SELECT {col} FROM {t}"); }""",
    "own class": """var r = new Report();
r.CommandText = "a" + x;""",
    "own initializer": """var r = new Job { Arguments = "a" + x, FileName = x };""",
    "command by full name with a parameter": (
        'var c = new Microsoft.Data.SqlClient.SqlCommand("SELECT @x"); c.Add(x);'
    ),
    "type that only ends like a command": (
        'var c = new Shop.MySqlCommandLog("SELECT " + x);'
    ),
}


@pytest.mark.parametrize("case", QUIET)
def test_fixed_text_and_other_types_are_quiet(case: str) -> None:
    assert _rules(QUIET[case]) == set()


CHANGED_IN_METHOD = {
    "out": "Fill(out col);",
    "ref": "Fill(ref col);",
    "tuple": "(t, col) = Both();",
    "captured": 'Action<string> set = v => col = v; set(Request.Query["a"]);',
    "assigned": "col = _last;",
    "in a branch": "if (_on) { col = _last; }",
    "default": "col ??= _last;",
    "appended": "col += _last;",
}


@pytest.mark.parametrize("case", CHANGED_IN_METHOD)
def test_parameter_that_a_private_method_changes_is_not_fixed(case: str) -> None:
    method = (
        "private void Check(string t, string col) { "
        + CHANGED_IN_METHOD[case]
        + ' using var c = new SqlCommand($"SELECT {col} FROM {t}"); }'
    )

    assert "SKY-D211" in _rules('Check("a", "b");|' + method)


@pytest.mark.parametrize(
    "argument", ['$"{x}"', '$@"b {x}"', '$"""b {x}"""', '$$"""b {{x}}"""', '"b" + x']
)
def test_private_method_that_receives_request_text_is_reported(argument: str) -> None:
    method = (
        "private void Check(string t, string col) "
        '{ using var c = new SqlCommand($"SELECT {col} FROM {t}"); }'
    )

    assert "SKY-D211" in _rules(f'Check("a", {argument});|' + method)


PARAMETER_TEXT = (
    'string.Format("A {0}", name)',
    'String.Format("A {0} {1}", Cat(), name)',
    'string.Format("A {0}\\n" + "B {1}", Cat(), name)',
    "string.Format(Template, Cat(), name)",
    'string.Concat("A ", name)',
    'string.Join(" ", "A", name)',
    '"A " + name.Trim()',
    '$"A {name}"',
)


@pytest.mark.parametrize("through_variable", [True, False])
@pytest.mark.parametrize("text", PARAMETER_TEXT)
def test_sql_built_from_a_plain_parameter_is_reported(
    text: str, through_variable: bool
) -> None:
    body = (
        f"var sql = {text}; var c = new SqlCommand(sql);"
        if through_variable
        else f"var c = new SqlCommand({text});"
    )
    source = (
        "using Microsoft.Data.SqlClient; public class Backups { "
        'private const string Template = "A {0} {1}"; '
        f"public void Restore(string name) {{ {body} }} }}"
    )

    found = scan_danger("Backups.cs", source)

    assert [(item["rule_id"], item["severity"]) for item in found] == [
        ("SKY-D211", "HIGH")
    ]


@pytest.mark.parametrize(
    ("file", "expected"),
    [("src/Shop/Plans.cs", {"SKY-D211"}), ("test/Shop.Tests/Plans.cs", set())],
)
def test_created_command_in_a_test_project_runs_sql_of_the_test(
    file: str, expected: set[str]
) -> None:
    source = (
        "public class Plans { private SqlConnection _db; "
        "public void Explain(Recorded query) { using var c = _db.CreateCommand(); "
        'c.CommandText = "EXPLAIN " + query.Sql; } }'
    )

    assert {item["rule_id"] for item in scan_danger(file, source)} == expected
