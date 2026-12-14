"""Request data the program made safe is quiet; every look-alike is reported.

Each case is the body of one controller action. ``SQL(v)`` and ``OPEN(v)`` stand
for putting ``v`` into SQL text and for reading the file ``v``.
"""

from __future__ import annotations

import re

import pytest

from skylos.visitors.languages.csharp.danger import scan_danger

USINGS = """using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
"""
PROGRAM = """
namespace Shop;

public enum Order { Newest, Oldest }

public class Filter
{
    public string Sort { get; set; }
    public void Normalize() { Sort = Sort + " "; }
}

public class ReportsController : ControllerBase
{
    private static readonly HashSet<string> Known = new() { "title", "price" };
    private static readonly Dictionary<string, string> Fields =
        new() { ["title"] = "t.title", ["price"] = "t.price" };
    private const string Fallback = "t.id";
    private readonly SqlConnection _db = new();
    private readonly HttpClient _http = new();
    private bool _debug;
    private Filter _kept;
    private void Reset() { _kept.Normalize(); }
%MEMBERS%

    [HttpGet]
    public IActionResult Get(string input, string other, string folder, Filter filter)
    {
        %BODY%
    }
}
"""
SQL_RULE = "SKY-D211"
PATH_RULE = "SKY-D215"


def _expand(code: str) -> str:
    code = re.sub(
        r"\bSQL\((.*?)\);",
        r'new SqlCommand("SELECT * FROM t ORDER BY " + \1, _db).ExecuteScalar();',
        code,
    )
    return re.sub(r"\bOPEN\((.*?)\);", r"System.IO.File.ReadAllText(\1);", code)


def _rules(body: str, members: str = "", before: str = "", usings: str = USINGS):
    source = (
        usings
        + before
        + PROGRAM.replace("%MEMBERS%", _expand(members)).replace(
            "%BODY%", _expand(body)
        )
    )
    return {finding["rule_id"] for finding in scan_danger("Reports.cs", source)}


ROOT = 'var full = Path.GetFullPath(Path.Combine("/data/files", input)); '

SAFE_TEXT = {
    "allowlist_return": "if (!Known.Contains(input)) return BadRequest(); SQL(input);",
    "allowlist_throw": 'if (!Known.Contains(input)) throw new ArgumentException("x"); SQL(input);',
    "allowlist_is_false": "if (Known.Contains(input) is false) return BadRequest(); SQL(input);",
    "allowlist_equals_false": "if (Known.Contains(input) == false) return BadRequest(); SQL(input);",
    "allowlist_not_true": "if (Known.Contains(input) != true) return BadRequest(); SQL(input);",
    "allowlist_is_not_true": "if (Known.Contains(input) is not true) return BadRequest(); SQL(input);",
    "allowlist_inside": "if (Known.Contains(input)) { SQL(input); } return Ok();",
    "allowlist_else": "if (!Known.Contains(input)) { return Ok(); } else { SQL(input); } return Ok();",
    "allowlist_and": "if (other != null && Known.Contains(input)) { SQL(input); } return Ok();",
    "allowlist_or_return": "if (other == null || !Known.Contains(input)) return Ok(); SQL(input);",
    "allowlist_inside_condition": "var ok = Known.Contains(input) && SQL_OK(input); return Ok();",
    "allowlist_ternary": 'var x = Known.Contains(input) ? input : "title"; SQL(x);',
    "allowlist_ternary_negated": 'var x = !Known.Contains(input) ? "title" : input; SQL(x);',
    "allowlist_overwrites": 'if (!Known.Contains(input)) { input = "title"; } SQL(input);',
    "allowlist_null_default": 'if (!Known.Contains(input ?? "")) return Ok(); SQL(input);',
    "allowlist_lowered": "if (!Known.Contains(input.ToLowerInvariant())) return Ok(); SQL(input);",
    "allowlist_continue": "foreach (var v in input.Split(',')) { if (!Known.Contains(v)) continue; SQL(v); } return Ok();",
    "allowlist_request_read_twice": 'if (!Known.Contains(Request.Query["s"])) return Ok(); SQL(Request.Query["s"]);',
    "allowlist_member": "if (!Known.Contains(filter.Sort)) return Ok(); SQL(filter.Sort);",
    "allowlist_in_lambda": "if (!Known.Contains(input)) return Ok(); Run(() => { SQL(input); }); return Ok();",
    "allowlist_in_try": "try { if (!Known.Contains(input)) return Ok(); SQL(input); } catch (Exception) { return Ok(); }",
    "allowlist_in_using": "using (var s = Open()) { if (!Known.Contains(input)) return Ok(); SQL(input); } return Ok();",
    "local_array": 'var names = new[] { "a", "b" }; if (!names.Contains(input)) return Ok(); SQL(input);',
    "local_list": 'var names = new List<string> { "a", "b" }; if (!names.Contains(input)) return Ok(); SQL(input);',
    "collection_expression": 'string[] names = ["a", "b"]; if (!names.Contains(input)) return Ok(); SQL(input);',
    "immutable_set": 'var names = ImmutableHashSet.Create("a", "b"); if (!names.Contains(input)) return Ok(); SQL(input);',
    "ordinal_ignore_case_set": 'var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "a" }; if (!names.Contains(input)) return Ok(); SQL(input);',
    "comparer_argument": "if (!Known.Contains(input, StringComparer.OrdinalIgnoreCase)) return Ok(); SQL(input);",
    "any_equals": "if (!Known.Any(k => k == input)) return Ok(); SQL(input);",
    "any_equals_ignore_case": "if (!Known.Any(k => k.Equals(input, StringComparison.OrdinalIgnoreCase))) return Ok(); SQL(input);",
    "pick_known": "var x = Known.FirstOrDefault(k => k == input); SQL(x);",
    "table_contains_key": "if (!Fields.ContainsKey(input)) return Ok(); SQL(input);",
    "table_index": "SQL(Fields[input]);",
    "table_default": 'var x = Fields.GetValueOrDefault(input, "t.id"); SQL(x);',
    "table_default_constant": "var x = Fields.GetValueOrDefault(input, Fallback); SQL(x);",
    "table_ternary": "var x = Fields.TryGetValue(input, out var f) ? f : Fallback; SQL(x);",
    "table_out_variable": "string f; if (!Fields.TryGetValue(input, out f)) return Ok(); SQL(f);",
    "equals_constant": 'if (input == "a") { SQL(input); } return Ok();',
    "equals_either": 'if (input == "a" || input == "b") { SQL(input); } return Ok();',
    "equals_neither_returns": 'if (input != "a" && input != "b") return Ok(); SQL(input);',
    "equals_const_member": "if (input != Fallback) return Ok(); SQL(input);",
    "equals_call": 'if (!input.Equals("a", StringComparison.OrdinalIgnoreCase)) return Ok(); SQL(input);',
    "equals_static_call": 'if (!string.Equals(input, "a", StringComparison.Ordinal)) return Ok(); SQL(input);',
    "is_pattern": 'if (input is "a" or "b") { SQL(input); } return Ok();',
    "is_not_pattern": 'if (input is not "a") return Ok(); SQL(input);',
    "switch_expression": 'var x = input switch { "a" => "t.a", "b" => "t.b", _ => "t.id" }; SQL(x);',
    "switch_expression_throws": 'var x = input switch { "a" => "t.a", _ => throw new ArgumentException(input) }; SQL(x);',
    "switch_expression_keeps_known": 'var x = input switch { "a" or "b" => input, _ => "t.id" }; SQL(x);',
    "switch_statement": 'string x; switch (input) { case "a": x = "t.a"; break; default: x = "t.id"; break; } SQL(x);',
    "switch_statement_case": 'switch (input) { case "a": case "b": SQL(input); break; default: return Ok(); } return Ok();',
    "ternary_constants": 'var x = input == "z" ? "a" : "b"; SQL(x);',
    "ternary_of_any_test": 'var x = input.Length > 3 ? "a" : "b"; SQL(x);',
    "if_else_constants": 'string x; if (input == "z") { x = "a"; } else { x = "b"; } SQL(x);',
    "overwritten": 'var x = input; x = "a"; SQL(x);',
    "overwritten_by_concat": 'var x = input; x = "a" + Fallback; SQL(x);',
    "number": "var n = int.Parse(input); SQL(n);",
    "number_arithmetic": "SQL((int.Parse(input) - 1) * 20);",
    "number_text": 'SQL(int.Parse(input).ToString("D4"));',
    "number_interpolated": 'SQL($"{int.Parse(input):D4} DESC");',
    "convert": "SQL(Convert.ToInt32(input));",
    "guid": 'SQL(Guid.Parse(input).ToString("N"));',
    "enum_parse": "SQL(Enum.Parse<Order>(input, true).ToString());",
    "enum_parse_cast": "var o = (Order)Enum.Parse(typeof(Order), input); SQL(o);",
    "enum_try_parse": "if (!Enum.TryParse<Order>(input, out var o)) return Ok(); SQL(o);",
    "enum_is_defined": "if (!Enum.IsDefined(typeof(Order), input)) return Ok(); SQL(input);",
    "empty_only": "if (!string.IsNullOrEmpty(input)) return Ok(); SQL(input);",
    "joined_constants": 'SQL(string.Join(", ", Known));',
}

UNSAFE_TEXT = {
    "direct": "SQL(input);",
    "check_only_logs": 'if (!Known.Contains(input)) { Console.WriteLine("x"); } SQL(input);',
    "check_of_other": "if (!Known.Contains(other)) return Ok(); SQL(input);",
    "check_reversed": "if (Known.Contains(input)) return Ok(); SQL(input);",
    "failing_branch": "if (!Known.Contains(input)) { SQL(input); } return Ok();",
    "failing_branch_is_false": "if (Known.Contains(input) is false) { SQL(input); } return Ok();",
    "failing_branch_else": "if (Known.Contains(input)) { return Ok(); } else { SQL(input); } return Ok();",
    "ternary_reversed": 'var x = Known.Contains(input) ? "title" : input; SQL(x);',
    "and_instead_of_or": "if (!Known.Contains(input) && other == null) return Ok(); SQL(input);",
    "or_instead_of_and": "if (Known.Contains(input) || _debug) { SQL(input); } return Ok();",
    "not_equal_to_one_of": 'if (input != "a" || _debug) { SQL(input); } return Ok();',
    "reassigned_after": "if (!Known.Contains(input)) return Ok(); input = other; SQL(input);",
    "appended_after": "if (!Known.Contains(input)) return Ok(); input += other; SQL(input);",
    "reassigned_in_branch": "if (!Known.Contains(input)) return Ok(); if (_debug) input = other; SQL(input);",
    "reassigned_in_loop": "if (!Known.Contains(input)) return Ok(); while (_debug) { SQL(input); input = other; } return Ok();",
    "reassigned_in_condition": "if (!Known.Contains(input) || (input = other) == null) return Ok(); SQL(input);",
    "reassigned_by_tuple": "if (!Known.Contains(input)) return Ok(); (input, folder) = (other, other); SQL(input);",
    "reassigned_by_ref": "if (!Known.Contains(input)) return Ok(); Fill(ref input); SQL(input);",
    "reassigned_by_lambda": "Action set = () => input = other; if (!Known.Contains(input)) return Ok(); set(); SQL(input);",
    "reassigned_by_lambda_block": "Action set = () => { if (_debug) { } input = other; }; if (!Known.Contains(input)) return Ok(); set(); SQL(input);",
    "reassigned_by_local_function": "if (!Known.Contains(input)) return Ok(); Set(); SQL(input); return Ok(); void Set() { input = other; }",
    "check_in_lambda": "Func<bool> ok = () => Known.Contains(input); SQL(input);",
    "check_in_lambda_returns": "Run(() => { if (!Known.Contains(input)) return; }); SQL(input);",
    "check_in_local_function": "SQL(input); return Ok(); void Check() { if (!Known.Contains(input)) throw new Exception(); }",
    "check_in_loop": "foreach (var k in Known) { if (!Known.Contains(input)) break; } SQL(input);",
    "check_of_loop_variable": "foreach (var v in input.Split(',')) { if (!Known.Contains(v)) return Ok(); } SQL(input);",
    "check_swallowed": "try { if (!Known.Contains(input)) throw new Exception(); } catch (Exception) { } SQL(input);",
    "check_after": "SQL(input); if (!Known.Contains(input)) return Ok(); return Ok();",
    "check_jumped_over": "if (_debug) goto use; if (!Known.Contains(input)) return Ok(); use: SQL(input);",
    "check_compiled_out": "\n#if STRICT\nif (!Known.Contains(input)) return Ok();\n#endif\nSQL(input);",
    "conditional_overwrite": 'var x = input; if (_debug) x = "a"; SQL(x);',
    "list_from_request": "var names = new List<string> { other }; if (!names.Contains(input)) return Ok(); SQL(input);",
    "list_split_from_request": "var names = new HashSet<string>(other.Split(',')); if (!names.Contains(input)) return Ok(); SQL(input);",
    "list_grows": 'var names = new List<string> { "a" }; names.Add(other); if (!names.Contains(input)) return Ok(); SQL(input);',
    "array_written": 'var names = new[] { "a" }; names[0] = other; if (!names.Contains(input)) return Ok(); SQL(input);',
    "list_passed_on": 'var names = new List<string> { "a" }; Extend(names); if (!names.Contains(input)) return Ok(); SQL(input);',
    "list_alias_grows": 'var names = new List<string> { "a" }; var same = names; same.Add(other); if (!names.Contains(input)) return Ok(); SQL(input);',
    "list_grows_in_lambda": 'var names = new List<string> { "a" }; Action add = () => names.Add(other); add(); if (!names.Contains(input)) return Ok(); SQL(input);',
    "culture_set": 'var names = new HashSet<string>(StringComparer.InvariantCultureIgnoreCase) { "a" }; if (!names.Contains(input)) return Ok(); SQL(input);',
    "unknown_comparer": 'var names = new HashSet<string>(_comparer) { "a" }; if (!names.Contains(input)) return Ok(); SQL(input);',
    "comparer_argument": "if (!Known.Contains(input, _comparer)) return Ok(); SQL(input);",
    "culture_equals": 'if (!string.Equals(input, "a", StringComparison.CurrentCultureIgnoreCase)) return Ok(); SQL(input);',
    "equals_other": "if (input != other) return Ok(); SQL(input);",
    "equals_trimmed": 'if (input.Trim() != "a") return Ok(); SQL(input);',
    "length_only": "if (input.Length != 4) return Ok(); SQL(input);",
    "substring_of_constant": 'if (!"title,price".Contains(input)) return Ok(); SQL(input);',
    "contains_constant": 'if (!input.Contains("title")) return Ok(); SQL(input);',
    "starts_with_constant": 'if (!input.StartsWith("title")) return Ok(); SQL(input);',
    "any_prefix": "if (!Known.Any(k => input.StartsWith(k))) return Ok(); SQL(input);",
    "any_or": "if (!Known.Any(k => k == input || _debug)) return Ok(); SQL(input);",
    "any_not_equal": "if (!Known.Any(k => k != input)) return Ok(); SQL(input);",
    "all_not_equal": "if (!Known.All(k => k != input)) return Ok(); SQL(input);",
    "regex_not_anchored": 'if (!Regex.IsMatch(input, "[a-z]+")) return Ok(); SQL(input);',
    "enum_try_parse_keeps_text": "if (!Enum.TryParse<Order>(input, out var o)) return Ok(); SQL(input);",
    "number_try_parse_keeps_text": "if (!int.TryParse(input, out var n)) return Ok(); SQL(input);",
    "number_plus_text": "var x = int.Parse(input) + other; SQL(x);",
    "number_with_request_format": "SQL(int.Parse(input).ToString(other));",
    "date_with_request_format": "var x = DateTime.Parse(input).ToString(other); SQL(x);",
    "number_as_character": "SQL((char)int.Parse(input));",
    "constant_request_format": "SQL(string.Format(other, 1));",
    "is_pattern_not": 'if (input is not "a") { SQL(input); } return Ok();',
    "is_type_pattern": "if (input is string s) { SQL(s + input); } return Ok();",
    "switch_default_keeps": 'var x = input switch { "a" => "t.a", _ => input }; SQL(x);',
    "switch_variable_keeps": 'var x = input switch { "a" => "t.a", var v => v }; SQL(x + input);',
    "switch_relational_keeps": 'var x = input switch { { Length: > 3 } => input, _ => "a" }; SQL(x);',
    "switch_of_other": 'var x = other switch { "a" => input, _ => "a" }; SQL(x);',
    "switch_statement_default": 'switch (input) { case "a": return Ok(); default: SQL(input); break; } return Ok();',
    "switch_statement_shared_default": 'switch (input) { case "a": default: SQL(input); break; } return Ok();',
    "switch_statement_after": 'switch (input) { case "a": break; } SQL(input);',
    "switch_statement_one_keeps": 'string x; switch (other) { case "a": x = "t.a"; break; default: x = input; break; } SQL(x);',
    "table_default_is_input": "var x = Fields.GetValueOrDefault(input, input); SQL(x);",
    "table_default_is_other": "SQL(Fields.TryGetValue(input, out var f) ? f : input);",
    "table_of_request_values": 'var map = new Dictionary<string, string> { ["a"] = other }; SQL(map[input]);',
    "table_written": 'var map = new Dictionary<string, string> { ["a"] = "b" }; map["c"] = other; SQL(map[input]);',
    "pick_or_input": "var x = Known.FirstOrDefault(k => k == input) ?? input; SQL(x);",
    "pick_default_is_input": "var x = Known.FirstOrDefault(k => k == input, input); SQL(x);",
    "null_default": 'var x = input ?? "a"; SQL(x);',
    "member_reassigned": "if (!Known.Contains(filter.Sort)) return Ok(); filter.Sort = other; SQL(filter.Sort);",
    "member_reassigned_by_alias": "var same = filter; if (!Known.Contains(filter.Sort)) return Ok(); same.Sort = other; SQL(filter.Sort);",
    "member_method_called": "if (!Known.Contains(filter.Sort)) return Ok(); filter.Normalize(); SQL(filter.Sort);",
    "member_owner_passed_on": "if (!Known.Contains(filter.Sort)) return Ok(); Change(filter); SQL(filter.Sort);",
    "member_owner_replaced": "if (!Known.Contains(filter.Sort)) return Ok(); filter = Load(other); SQL(filter.Sort + input);",
    "member_changed_through_alias": "var same = filter; if (!Known.Contains(filter.Sort)) return Ok(); same.Normalize(); SQL(filter.Sort);",
    "member_changed_through_field": "_kept = filter; if (!Known.Contains(filter.Sort)) return Ok(); Reset(); SQL(filter.Sort);",
    "ref_alias": "ref string same = ref input; if (!Known.Contains(input)) return Ok(); same = other; SQL(input);",
    "reassigned_inside_template": 'if (!Known.Contains(input)) return Ok(); var s = $"{input = other}"; SQL(input);',
    "list_insert": 'var names = new List<string> { "a" }; names.Insert(0, other); if (!names.Contains(input)) return Ok(); SQL(input);',
    "equals_static_other": "if (!string.Equals(input, other, StringComparison.Ordinal)) return Ok(); SQL(input);",
    "joined_by_a_project_operator": "SQL(_folder / input);",
    "number_operator_is_known_only_with_a_number": "SQL(_folder - input);",
    "local_hides_member": "var Known = new List<string> { other }; if (!Known.Contains(input)) return Ok(); SQL(input);",
    "loop_variable_hides_member": "foreach (var Known in Load(other)) { if (!Known.Contains(input)) return Ok(); SQL(input); } return Ok();",
    "local_hides_constant": "var Fallback = other; if (input != Fallback) return Ok(); SQL(input);",
    "redirect_guard_is_not_for_sql": "if (!Url.IsLocalUrl(input)) return Ok(); SQL(input);",
    "quotes_inside_hole": 'var x = $"{Request.Query["v"].ToString()} DESC"; SQL(x);',
    "quotes_inside_nested_hole": 'var x = $"{(_debug ? $"{Request.Query["v"]}" : "a")} DESC"; SQL(x);',
}


@pytest.mark.parametrize("body", SAFE_TEXT.values(), ids=SAFE_TEXT)
def test_text_the_program_chose_is_quiet(body):
    assert SQL_RULE not in _rules(body.replace("SQL_OK(input)", "Check(_db, input)"))


@pytest.mark.parametrize("body", UNSAFE_TEXT.values(), ids=UNSAFE_TEXT)
def test_text_the_request_chose_is_reported(body):
    assert SQL_RULE in _rules(body)


CHECK = "if (!Options.Contains(input)) return Ok(); SQL(input);"

SAFE_MEMBERS = {
    "array": 'private static readonly string[] Options = { "a", "b" };',
    "new_array": 'private static readonly string[] Options = new[] { "a", "b" };',
    "from_other_member": "private static readonly HashSet<string> Options = new(Fields.Keys);",
    "named_constants": "private static readonly HashSet<string> Options = new() { Fallback, nameof(Filter.Sort) };",
    "to_hash_set": 'private static readonly ISet<string> Options = new[] { "a" }.ToHashSet();',
    "public_read_only": 'public static readonly IReadOnlySet<string> Options = new HashSet<string> { "a" };',
    "public_immutable": 'public static readonly ImmutableHashSet<string> Options = ImmutableHashSet.Create("a");',
    "property": 'private static IReadOnlyList<string> Options { get; } = new List<string> { "a" };',
    "computed_property": 'private static string[] Options => new[] { "a" };',
    "field_not_readonly": 'private List<string> Options = new() { "a" };',
}

UNSAFE_MEMBERS = {
    "public_array": 'public static readonly string[] Options = { "a" };',
    "public_set": 'public static readonly HashSet<string> Options = new() { "a" };',
    "grows_elsewhere": 'private static readonly HashSet<string> Options = new() { "a" }; public void Add(string v) { Options.Add(v); }',
    "grows_through_this": 'private readonly HashSet<string> Options = new() { "a" }; public void Add(string v) { this.Options.Add(v); }',
    "replaced_elsewhere": 'private HashSet<string> Options = new() { "a" }; public void Set(HashSet<string> v) { Options = v; }',
    "written_elsewhere": 'private static readonly string[] Options = { "a" }; public void Set(string v) { Options[0] = v; }',
    "handed_out": 'private readonly HashSet<string> Options = new() { "a" }; public HashSet<string> All() { return Options; }',
    "filled_in_constructor": "private readonly HashSet<string> Options; public ReportsController(HashSet<string> o) { Options = o; }",
    "unknown_start": "private static readonly HashSet<string> Options = Load();",
    "virtual_property": 'protected virtual IReadOnlyList<string> Options => new[] { "a" };',
    "settable_property": 'public List<string> Options { get; set; } = new() { "a" };',
    "init_property": 'public IReadOnlyList<string> Options { get; init; } = new[] { "a" };',
    "environment_value": 'private static readonly HashSet<string> Options = new() { Environment.GetEnvironmentVariable("X") };',
    "culture_comparer": 'private static readonly HashSet<string> Options = new(StringComparer.CurrentCultureIgnoreCase) { "a" };',
    "plain_text": 'private const string Options = "a,b";',
}


@pytest.mark.parametrize("member", SAFE_MEMBERS.values(), ids=SAFE_MEMBERS)
def test_constant_collection_member_is_an_allowlist(member):
    assert SQL_RULE not in _rules(CHECK, member)


@pytest.mark.parametrize("member", UNSAFE_MEMBERS.values(), ids=UNSAFE_MEMBERS)
def test_collection_that_can_change_is_no_allowlist(member):
    assert SQL_RULE in _rules(CHECK, member)


def test_bound_property_is_checked_until_other_code_runs():
    member = "[BindProperty] public string Sort { get; set; }"
    check = "if (!Known.Contains(Sort)) return Ok(); "
    assert SQL_RULE not in _rules(check + "SQL(Sort);", member)
    assert SQL_RULE not in _rules(check + "SQL(this.Sort);", member)
    assert SQL_RULE in _rules(check + "Reload(); SQL(Sort);", member)
    assert SQL_RULE in _rules(check + "this.Sort = other; SQL(Sort);", member)
    assert SQL_RULE in _rules(check + "Load(this); SQL(Sort);", member)
    assert SQL_RULE in _rules('{ var Sort = "a"; } SQL(Sort);', member)


def test_mutable_collection_in_partial_class_is_no_allowlist():
    member = 'private static readonly HashSet<string> Options = new() { "a" };'
    source = (USINGS + PROGRAM).replace("public class Rep", "public partial class Rep")
    source = source.replace("%MEMBERS%", member).replace("%BODY%", _expand(CHECK))
    assert SQL_RULE in {f["rule_id"] for f in scan_danger("R.cs", source)}


PROJECT_TYPES = {
    "set": (
        "public class HashSet<T> { public void Add(T v) { } public bool Contains(T v) => true; }",
        "if (!Known.Contains(input)) return Ok(); SQL(input);",
    ),
    "enum": (
        "public static class Enum { public static string Parse<T>(string v) => v; }",
        "SQL(Enum.Parse<Order>(input));",
    ),
    "string_comparison": (
        "public static class StringComparer { public static object Ordinal; }",
        "if (!Known.Contains(input, StringComparer.Ordinal)) return Ok(); SQL(input);",
    ),
    "guid": (
        "public class Guid { public static Guid Parse(string v) => null; }",
        "var g = Guid.Parse(input) + other; SQL(g);",
    ),
}


@pytest.mark.parametrize(
    ("declared", "body"), PROJECT_TYPES.values(), ids=PROJECT_TYPES
)
def test_project_type_with_a_framework_name_proves_nothing(declared, body):
    before = f"namespace Shop {{ {declared} }}\n"
    assert SQL_RULE in _rules(body, before=before)


def test_alias_to_a_project_type_proves_nothing():
    usings = USINGS + "using Enum = Shop.Text.Enum;\n"
    assert SQL_RULE in _rules("SQL(Enum.Parse<Order>(input));", usings=usings)
    usings = USINGS + "using Choice = System.Enum;\n"
    assert SQL_RULE not in _rules("SQL(Choice.Parse<Order>(input));", usings=usings)


FULL_CHECK = 'if (!full.StartsWith("/data/files/")) return Ok(); '

SAFE_PATHS = {
    "dotless_name": """OPEN(Path.Combine("/srv", "list_" + input.Replace(".", "")));""",
    "dotless_hole": """OPEN(Path.Join("/srv", $"list_{input.Replace(".", string.Empty)}.csv"));""",
    "dotless_below_folder": """OPEN("/srv/lists/" + input.Replace(".", "_") + ".csv");""",
    "dotless_char": """var name = $"list_{input.Replace('.', '_')}.csv"; OPEN(Path.Join("/srv", name));""",
    "two_dotless": """OPEN($"/srv/{input.Replace(".", "")}-{other.Replace(".", "")}.csv");""",
    "literal_folder": ROOT + FULL_CHECK + "OPEN(full);",
    "ordinal": ROOT
    + 'if (!full.StartsWith("/data/files/", StringComparison.Ordinal)) return Ok(); OPEN(full);',
    "is_false": ROOT
    + 'if (full.StartsWith("/data/files/") is false) return Ok(); OPEN(full);',
    "inside": ROOT
    + 'if (full.StartsWith("/data/files/")) { OPEN(full); } return Ok();',
    "and_exists": ROOT
    + 'if (full.StartsWith("/data/files/") && System.IO.File.Exists(full)) { OPEN(full); } return Ok();',
    "separator_member": 'var root = Path.GetFullPath("files"); '
    + ROOT
    + "if (!full.StartsWith(root + Path.DirectorySeparatorChar)) return Ok(); OPEN(full);",
    "separator_interpolated": 'var root = Path.GetFullPath("files"); '
    + ROOT
    + 'if (!full.StartsWith($"{root}{Path.DirectorySeparatorChar}")) return Ok(); OPEN(full);',
    "separator_added_if_missing": "var root = Path.GetFullPath(_root); if (!root.EndsWith(Path.DirectorySeparatorChar)) root += Path.DirectorySeparatorChar; "
    + ROOT
    + "if (!full.StartsWith(root)) return Ok(); OPEN(full);",
    "checked_by_resolving": 'if (!Path.GetFullPath(input).StartsWith("/data/files/")) return Ok(); OPEN(input);',
    "checked_by_resolving_then_copied": 'if (!Path.GetFullPath(input).StartsWith("/data/files/")) return Ok(); var path = input; OPEN(path);',
    "copied_after": ROOT + FULL_CHECK + "var path = full; OPEN(path);",
    "with_suffix": ROOT + FULL_CHECK + 'OPEN(full + ".bak");',
    "file_name_in_variable": "var leaf = Path.GetFileName(input); OPEN(Path.Combine(_settings.Folder, leaf));",
    "file_name_joined_first": "var path = Path.Combine(_settings.Folder, Path.GetFileName(input)); OPEN(path);",
    "file_name_made_full": "var path = Path.GetFullPath(Path.Combine(_settings.Folder, Path.GetFileName(input))); OPEN(path);",
    "file_name_after_slash": 'OPEN($"{_settings.Folder}/{Path.GetFileName(input)}");',
    "separator_after_trim": "var root = Path.GetFullPath(\"files\").TrimEnd('/'); "
    + ROOT
    + 'if (!full.StartsWith(root + "/")) return Ok(); OPEN(full);',
    "folder_below_the_application": ROOT
    + 'if (!full.StartsWith(Path.Combine(AppContext.BaseDirectory, "files") + "/")) return Ok(); OPEN(full);',
    "folder_from_settings": ROOT
    + 'if (!full.StartsWith($"{_settings.Folder}/")) return Ok(); OPEN(full);',
    "temporary_folder": ROOT
    + "if (!full.StartsWith(Path.GetTempPath())) return Ok(); OPEN(full);",
    "fixed_name_below_a_checked_folder": ROOT
    + FULL_CHECK
    + 'const string Cover = "cover.jpg"; OPEN(Path.Combine(full, Cover));',
    "listed_file": 'var file = new DirectoryInfo("/data/files").GetFiles().FirstOrDefault(f => f.Name == input); if (file == null) return NotFound(); OPEN(file.FullName);',
    "listed_path": 'var file = Directory.GetFiles("/data/files").First(f => Path.GetFileName(f) == input); OPEN(file);',
    "listed_in_loop": 'foreach (var f in Directory.EnumerateFiles("/data/files")) { if (Path.GetFileName(f) == input) { OPEN(f); } } return Ok();',
    "listed_name_joined": 'var file = new DirectoryInfo("/data/files").GetFiles().Single(f => f.Name == input); OPEN(Path.Combine("/data/files", file.Name));',
    "listed_filtered": 'var file = new DirectoryInfo("/data/files").GetFiles("*.txt").Where(f => f.Length > 0).OrderBy(f => f.Name).ToList().Find(f => f.Name == input); OPEN(file.FullName);',
    "listed_contains": 'var files = Directory.GetFiles("/data/files"); if (!files.Contains(input)) return Ok(); OPEN(input);',
    "allowed_name": 'if (!Known.Contains(input)) return Ok(); OPEN(Path.Combine("/data/files", input));',
}

UNSAFE_PATHS = {
    "dotless_may_be_absolute": """OPEN(Path.Combine("/srv", input.Replace(".", "")));""",
    "dotless_hole_first": """OPEN(Path.Combine("/srv", $"{input.Replace(".", "")}.csv"));""",
    "dotless_beside_folder": """OPEN("/srv/app" + input.Replace(".", "") + ".csv");""",
    "dotless_only_slash_before": """OPEN("/" + input.Replace(".", ""));""",
    "dotless_dots_meet": """OPEN($"/srv/a/{input.Replace(".", "")}.{other.Replace(".", "")}.{folder.Replace(".", "")}");""",
    "dotless_steps_written": """OPEN("/srv/a/" + input.Replace(".", "") + "../../" + other.Replace(".", ""));""",
    "dotless_and_request": """OPEN("/srv/a/" + input.Replace(".", "") + other);""",
    "dotless_puts_dots_in": """OPEN("/srv/a/" + input.Replace(".", ".."));""",
    "dotless_puts_escape_in": """OPEN("/srv/a/" + input.Replace(".", "\\u002e"));""",
    "dotless_puts_request_in": """OPEN("/srv/a/" + input.Replace(".", other));""",
    "only_parent_steps_replaced": """OPEN("/srv/a/" + input.Replace("../", ""));""",
    "other_text_replaced": """OPEN("/srv/a/" + input.Replace("-", ""));""",
    "dotless_start_unknown": """OPEN(folder + input.Replace(".", ""));""",
    "not_checked": ROOT + "OPEN(full);",
    "check_only_logs": ROOT
    + 'if (!full.StartsWith("/data/files/")) { Console.WriteLine("x"); } OPEN(full);',
    "check_reversed": ROOT
    + 'if (full.StartsWith("/data/files/")) return Ok(); OPEN(full);',
    "failing_branch": ROOT
    + 'if (!full.StartsWith("/data/files/")) { OPEN(full); } return Ok();',
    "not_a_full_path": 'var full = Path.Combine("/data/files/", input); '
    + FULL_CHECK
    + "OPEN(full);",
    "raw_input_checked": 'if (!input.StartsWith("/data/files/")) return Ok(); OPEN(input);',
    "sibling_folder": ROOT
    + 'if (!full.StartsWith("/data/files")) return Ok(); OPEN(full);',
    "sibling_folder_variable": 'var root = Path.GetFullPath("files"); '
    + ROOT
    + "if (!full.StartsWith(root)) return Ok(); OPEN(full);",
    "sibling_folder_trimmed": 'var root = Path.GetFullPath("files/").TrimEnd(Path.DirectorySeparatorChar); '
    + ROOT
    + "if (!full.StartsWith(root)) return Ok(); OPEN(full);",
    "root_of_the_disk": ROOT + 'if (!full.StartsWith("/")) return Ok(); OPEN(full);',
    "root_of_a_drive": ROOT
    + 'if (!full.StartsWith("C:\\\\")) return Ok(); OPEN(full);',
    "separator_only": ROOT
    + "if (!full.StartsWith(Path.DirectorySeparatorChar.ToString())) return Ok(); OPEN(full);",
    "application_folder": ROOT
    + 'if (!full.StartsWith(_env.ContentRootPath + "/")) return Ok(); OPEN(full);',
    "file_name_alone": "var leaf = Path.GetFileName(input); OPEN(leaf);",
    "file_name_for_a_folder_call": "var path = Path.Combine(_settings.Folder, Path.GetFileName(input)); Directory.Delete(path, true);",
    "file_name_for_a_folder_object": "var path = Path.Combine(_settings.Folder, Path.GetFileName(input)); new DirectoryInfo(path).Delete(true);",
    "file_name_then_more": 'var path = Path.Combine(_settings.Folder, Path.GetFileName(input)); OPEN(path + "/secrets.json");',
    "file_name_without_separator": "var path = _settings.Folder + Path.GetFileName(input); OPEN(path);",
    "file_name_reassigned": "var leaf = Path.GetFileName(input); leaf = input; OPEN(Path.Combine(_settings.Folder, leaf));",
    "file_name_rewritten": 'var leaf = Path.GetFileName(input); OPEN(Path.Combine(_settings.Folder, leaf.Replace("_", "/")));',
    "file_name_in_application_folder": "var home = AppContext.BaseDirectory; var path = Path.Combine(home, Path.GetFileName(input)); OPEN(path);",
    "file_name_after_step_up": 'var path = Path.Combine(_settings.Folder, "..", Path.GetFileName(input)); OPEN(path);',
    "application_folder_variable": 'var root = Directory.GetCurrentDirectory(); if (!root.EndsWith("/")) root += "/"; '
    + ROOT
    + "if (!full.StartsWith(root)) return Ok(); OPEN(full);",
    "application_folder_joined": ROOT
    + 'if (!full.StartsWith(Path.Combine(AppContext.BaseDirectory, "") + "/")) return Ok(); OPEN(full);',
    "application_folder_relative": ROOT
    + 'if (!full.StartsWith(Path.GetFullPath(".") + "/")) return Ok(); OPEN(full);',
    "folder_around_the_application": ROOT
    + 'if (!full.StartsWith(Path.GetDirectoryName(AppContext.BaseDirectory) + "/")) return Ok(); OPEN(full);',
    "folder_around_the_application_joined": ROOT
    + 'if (!full.StartsWith(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..")) + "/")) return Ok(); OPEN(full);',
    "folder_around_the_application_object": ROOT
    + 'if (!full.StartsWith(Directory.GetParent(AppContext.BaseDirectory).FullName + "/")) return Ok(); OPEN(full);',
    "empty_folder_name": 'const string Nothing = ""; '
    + ROOT
    + 'if (!full.StartsWith(Nothing + "/")) return Ok(); OPEN(full);',
    "drive_name": 'const string Drive = "C:"; '
    + ROOT
    + 'if (!full.StartsWith(Drive + "/")) return Ok(); OPEN(full);',
    "root_of_the_checked_path": ROOT
    + "if (!full.StartsWith(Path.GetPathRoot(full))) return Ok(); OPEN(full);",
    "named_step_up_after": 'const string Up = ".."; '
    + ROOT
    + FULL_CHECK
    + 'OPEN(Path.Combine(full, Up, "secret"));',
    "named_step_up_in_template": 'const string Up = ".."; '
    + ROOT
    + FULL_CHECK
    + 'OPEN($"{full}/{Up}/secret");',
    "joined_by_a_project_operator": "OPEN(_root / input);",
    "folder_from_request": "var root = Path.GetFullPath(folder) + Path.DirectorySeparatorChar; "
    + ROOT
    + "if (!full.StartsWith(root)) return Ok(); OPEN(full);",
    "other_path_checked": ROOT
    + "var second = Path.GetFullPath(other); "
    + FULL_CHECK
    + "OPEN(second);",
    "other_direction": ROOT
    + 'if (!"/data/files/".StartsWith(full)) return Ok(); OPEN(full);',
    "folder_anywhere": ROOT
    + 'if (!full.Contains("/data/files/")) return Ok(); OPEN(full);',
    "ends_with": ROOT + 'if (!full.EndsWith("/data/files/")) return Ok(); OPEN(full);',
    "joined_after": ROOT + FULL_CHECK + "OPEN(Path.Combine(full, other));",
    "appended_after": ROOT + FULL_CHECK + "OPEN(full + other);",
    "steps_up_after": ROOT + FULL_CHECK + 'OPEN(full + "/../../secret");',
    "steps_up_joined": ROOT + FULL_CHECK + 'OPEN(Path.Combine(full, "../../secret"));',
    "decoded_after": ROOT + FULL_CHECK + "OPEN(Uri.UnescapeDataString(full));",
    "copied_then_decoded": ROOT
    + FULL_CHECK
    + "var path = full; OPEN(Uri.UnescapeDataString(path));",
    "decoded_into_variable": ROOT
    + FULL_CHECK
    + "var path = Uri.UnescapeDataString(full); OPEN(path);",
    "resolved_then_joined": 'if (!Path.GetFullPath(input).StartsWith("/data/files/")) return Ok(); OPEN(Path.Combine("/data/other", input));',
    "resolved_then_appended": 'if (!Path.GetFullPath(input).StartsWith("/data/files/")) return Ok(); OPEN(input + ".bak");',
    "resolved_then_changed": 'if (!Path.GetFullPath(input).StartsWith("/data/files/")) return Ok(); input = other; OPEN(input);',
    "resolved_joined_checked": 'if (!Path.GetFullPath(Path.Combine("/data/files", input)).StartsWith("/data/files/")) return Ok(); OPEN(input);',
    "replaced_after": ROOT + FULL_CHECK + 'OPEN(full.Replace("_", "/../"));',
    "reassigned_after": ROOT + FULL_CHECK + "full = other; OPEN(full);",
    "raw_input_used": ROOT + FULL_CHECK + "OPEN(input);",
    "listed_in_request_folder": "var file = Directory.GetFiles(folder).First(f => f == input); OPEN(file);",
    "listed_by_request_pattern": 'var file = Directory.GetFiles("/data/files", input).First(); OPEN(file);',
    "listed_or_input": 'var file = Directory.GetFiles("/data/files").FirstOrDefault(f => f == input) ?? input; OPEN(file);',
    "listed_default_is_input": 'var file = Directory.GetFiles("/data/files").FirstOrDefault(f => f == input, input); OPEN(file);',
    "listed_then_replaced": 'var file = new DirectoryInfo("/data/files").GetFiles().First(f => f.Name == input); file = new FileInfo(other); OPEN(file.FullName);',
    "listed_folder_joined": 'var file = new DirectoryInfo("/data/files").GetFiles().First(f => f.Name == input); OPEN(Path.Combine(file.DirectoryName, other));',
    "unknown_listing_name": "var file = _uploads.GetFiles().First(f => f.Name == input); OPEN(file.Name);",
    "not_a_listing": "var file = _uploads.Load().First(f => f.Name == input); OPEN(file.FullName);",
}


@pytest.mark.parametrize("body", SAFE_PATHS.values(), ids=SAFE_PATHS)
def test_path_that_stays_in_its_folder_is_quiet(body):
    assert PATH_RULE not in _rules(body)


@pytest.mark.parametrize("body", UNSAFE_PATHS.values(), ids=UNSAFE_PATHS)
def test_path_that_can_leave_its_folder_is_reported(body):
    assert PATH_RULE in _rules(body)


def test_contained_path_is_still_request_text_for_other_rules():
    assert SQL_RULE in _rules(ROOT + FULL_CHECK + "SQL(full);")


def test_folder_from_a_readonly_field():
    body = ROOT + "if (!full.StartsWith(_root)) return Ok(); OPEN(full);"
    member = (
        "private readonly string _root; public ReportsController(string root) "
        "{ _root = Path.GetFullPath(root)%s; }"
    )
    assert PATH_RULE not in _rules(body, member % " + Path.DirectorySeparatorChar")
    assert PATH_RULE in _rules(body, member % "")
    rewritten = member % ' + "/"' + " public void Set(string v) { _root = v; }"
    assert PATH_RULE in _rules(body, rewritten.replace("readonly ", ""))


def test_project_path_type_proves_nothing():
    before = (
        "namespace Shop { public static class Path { "
        "public static string GetFullPath(string v) => v; } }\n"
    )
    body = "var full = Path.GetFullPath(input); " + FULL_CHECK + "OPEN(full);"
    assert PATH_RULE in _rules(body, before=before)
    assert PATH_RULE not in _rules(body)
    member = "private readonly PathTools Path = new();"
    assert PATH_RULE in _rules(body, member)


OTHER_USES = {
    "command": ("SKY-D212", 'Process.Start("sh", "-c " + input);'),
    "request": ("SKY-D216", "_http.GetStringAsync(input);"),
    "redirect": ("SKY-D230", "return Redirect(input);"),
    "page": ("SKY-D228", 'return Content(input, "text/html");'),
}


@pytest.mark.parametrize(("rule", "use"), OTHER_USES.values(), ids=OTHER_USES)
def test_every_rule_reads_the_same_value(rule, use):
    assert rule in _rules(use)
    assert rule not in _rules("if (!Known.Contains(input)) return BadRequest(); " + use)
    assert rule in _rules('if (!Known.Contains(input)) Log("x"); ' + use)


HELPER = "private object Run(%s) { return SQL(v); }"


def test_helper_is_judged_by_what_it_is_given():
    text, number = HELPER % "string v", HELPER % "int v"
    assert SQL_RULE in _rules("Run(input);", text)
    assert SQL_RULE not in _rules("Run(int.Parse(input));", number)
    assert SQL_RULE not in _rules("var n = int.Parse(input); Run(n);", number)
    assert SQL_RULE not in _rules("Run(Enum.Parse<Order>(input));", HELPER % "Order v")


def _file_rules(body: str, helper: str) -> set[str]:
    return _rules(body, helper) & {PATH_RULE}


def test_checked_value_stays_checked_in_a_helper():
    helper = "private string Read(string p) { return OPEN(p); }"
    assert _file_rules("Read(input);", helper)
    assert not _file_rules(
        "if (!Known.Contains(input)) return Ok(); Read(input);", helper
    )
    assert not _file_rules(ROOT + FULL_CHECK + "Read(full);", helper)
    assert _file_rules(ROOT + FULL_CHECK + "Read(full); Read(other);", helper)
    decoding = (
        "private string Read(string p) { return OPEN(Uri.UnescapeDataString(p)); }"
    )
    assert _file_rules(ROOT + FULL_CHECK + "Read(full);", decoding)
    joining = 'private string Read(string p) { return OPEN(Path.Combine("/x", p)); }'
    resolved = 'if (!Path.GetFullPath(input).StartsWith("/data/files/")) return Ok(); '
    assert _file_rules(resolved + "Read(input);", joining)


def test_sink_inside_a_safe_expression_is_still_found():
    assert PATH_RULE in _rules(
        'var x = System.IO.File.ReadAllText(input) == "a" ? "b" : "c";'
    )


def test_version_is_a_number_only_when_it_is_the_framework_type():
    action = (
        '[HttpGet] public string Read(%s version) { return OPEN($"/data/{version}"); }'
    )
    assert PATH_RULE not in _rules("return Ok();", action % "Version")
    assert PATH_RULE in _rules(
        "return Ok();",
        action % "Version",
        before="namespace Shop { public class Version { public string Text; } }\n",
    )
    assert PATH_RULE in _rules(
        "return Ok();",
        action % "Version",
        usings=USINGS.replace("using System;\n", ""),
    )


def test_deep_expression_does_not_stop_the_scan():
    nested = "(" * 400 + "input" + ")" * 400
    assert SQL_RULE in _rules(f"var x = {nested}; SQL(x);")
    joined = " + ".join(["input"] * 600)
    assert SQL_RULE in _rules(f"var x = {joined}; SQL(x);")
