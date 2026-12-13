"""Request data that the program made safe must be quiet, and its look-alikes not.

Every case runs through the same two sinks, so a value that one rule trusts and
another does not shows up as a failure.
"""

import textwrap

import pytest

pytest.importorskip("tree_sitter_java")

from skylos.visitors.languages.java import scan_java_file

SINKS = """
Runtime.getRuntime().exec(new String[] {"sh", "-c", x});
db.createStatement().executeQuery("SELECT * FROM t ORDER BY " + x);
"""
RULES = {"SKY-D211", "SKY-D212"}

PROGRAM = """\
package app;

import java.math.*;
import java.sql.*;
import java.time.*;
import java.util.*;
import java.util.stream.*;
import javax.servlet.http.*;

public class App extends HttpServlet {
    private static final Set<String> ALLOWED = Set.of("a", "b");
    private static final Map<String, String> COLUMNS = Map.of("a", "name", "b", "age");
    private static final String TABLE = "items";
    private Connection db;
    private boolean on;
    @FIELDS@

    enum Kind { A, B }

    protected void doGet(HttpServletRequest r, HttpServletResponse res) throws Exception {
        String p = r.getParameter("v");
        String q = r.getParameter("w");
@BODY@
    }
}
"""


def scan(tmp_path, body, fields="", files=None, imports=None):
    source = PROGRAM if imports is None else PROGRAM.replace("java.util.*", imports)
    body = textwrap.dedent(body).replace("@SINKS@", SINKS)
    source = source.replace("@FIELDS@", textwrap.dedent(fields))
    source = source.replace("@BODY@", textwrap.indent(body, " " * 8))
    return scan_source(tmp_path, source, files)


def scan_source(tmp_path, source, files=None):
    folder = tmp_path / "src" / "main" / "java" / "app"
    folder.mkdir(parents=True)
    for name, text in {"App.java": source, **(files or {})}.items():
        (folder / name).write_text(text, encoding="utf-8")
    return scan_java_file(str(folder / "App.java"), {})[7]


def reported(findings):
    return {finding["rule_id"] for finding in findings} & RULES


def cases(table):
    return [pytest.param(*value, id=name) for name, value in table.items()]


SAFE = {
    "allowlist_return": (
        "String x = p;\nif (!ALLOWED.contains(x)) return;\n@SINKS@",
        "",
    ),
    "allowlist_unmodifiable_copy": (
        "String x = p;\nif (NAMES.contains(x)) {\n@SINKS@\n}",
        "static final Set<String> NAMES = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(\"a\", \"b\")));",
    ),
    "allowlist_filled_with_constants": (
        "String x = p;\nif (NAMES.contains(x)) {\n@SINKS@\n}",
        "private static final Set<String> NAMES = new HashSet<>();\nstatic { NAMES.add(\"a\"); NAMES.add(\"b\"); }",
    ),
    "allowlist_stream": (
        "String x = p;\nif (NAMES.contains(x)) {\n@SINKS@\n}",
        "private static final Set<String> NAMES = Stream.of(\"a\", \"b\").collect(Collectors.toSet());",
    ),
    "allowlist_of_map_keys": (
        "String x = p;\nif (!COLUMNS.containsKey(x)) { x = \"a\"; }\n@SINKS@",
        "",
    ),
    "allowlist_local": (
        "List<String> names = List.of(\"a\", \"b\");\nString x = p;\nif (!names.contains(x)) { throw new Exception(); }\n@SINKS@",
        "",
    ),
    "allowlist_and_other_check": (
        "String x = p;\nif (x != null && ALLOWED.contains(x)) {\n@SINKS@\n}",
        "",
    ),
    "allowlist_or_null_exits": (
        "String x = p;\nif (x == null || !ALLOWED.contains(x)) { return; }\n@SINKS@",
        "",
    ),
    "allowlist_compared_with_false": (
        "String x = p;\nif (ALLOWED.contains(x) == false) { return; }\n@SINKS@",
        "",
    ),
    "allowlist_in_loop": (
        "for (String x : r.getParameterValues(\"v\")) {\n    if (!ALLOWED.contains(x)) { continue; }\n@SINKS@\n}",
        "",
    ),
    "allowlist_each": ("for (String x : ALLOWED) {\n@SINKS@\n}", ""),
    "either_constant": (
        "String x = p;\nif (\"a\".equals(x) || x.equals(\"b\")) {\n@SINKS@\n}",
        "",
    ),
    "objects_equals": ("String x = p;\nif (Objects.equals(x, TABLE)) {\n@SINKS@\n}", ""),
    "ternary_allowlist": ("String x = ALLOWED.contains(p) ? p : \"a\";\n@SINKS@", ""),
    "ternary_reversed_allowlist": ("String x = !ALLOWED.contains(p) ? \"a\" : p;\n@SINKS@", ""),
    "lookup": ("String x = COLUMNS.get(p);\n@SINKS@", ""),
    "lookup_default": ("String x = COLUMNS.getOrDefault(p, TABLE);\n@SINKS@", ""),
    "case_label": (
        "String x = p;\nswitch (x) {\n    case \"a\":\n    case \"b\":\n        break;\n    default:\n        return;\n}\n@SINKS@",
        "",
    ),
    "case_label_inside": (
        "String x = p;\nswitch (x) {\n    case \"a\", \"b\" -> {\n@SINKS@\n    }\n    default -> throw new Exception();\n}",
        "",
    ),
    "arrow_switch": (
        "String x;\nswitch (p) {\n    case \"a\" -> x = \"name\";\n    default -> x = \"age\";\n}\n@SINKS@",
        "",
    ),
    "switch_yield": (
        "String x = switch (p) {\n    case \"a\": yield \"name\";\n    default: yield \"age\";\n};\n@SINKS@",
        "",
    ),
    "switch_value_throws": (
        "String x = switch (p) {\n    case \"a\" -> p;\n    default -> throw new Exception();\n};\n@SINKS@",
        "",
    ),
    "number": ("int x = Integer.parseInt(p);\n@SINKS@", ""),
    "number_text": ("String x = \"\" + (Long.parseLong(p) + 1);\n@SINKS@", ""),
    "number_wrapper": ("Integer x = Integer.valueOf(p);\n@SINKS@", ""),
    "big_number": ("String x = new BigDecimal(p).toString();\n@SINKS@", ""),
    "date": ("String x = LocalDate.parse(p).toString();\n@SINKS@", ""),
    "boolean": ("boolean x = Boolean.parseBoolean(p);\n@SINKS@", ""),
    "size": ("List<String> xs = Arrays.asList(p.split(\",\"));\nint x = xs.size();\n@SINKS@", ""),
    "number_or_default": (
        "String x = \"1\";\ntry {\n    x = String.valueOf(Integer.parseInt(p));\n} catch (NumberFormatException e) {\n    x = \"0\";\n}\n@SINKS@",
        "",
    ),
    "formatted_number": ("String x = String.format(\"%d\", Integer.parseInt(p));\n@SINKS@", ""),
    "uuid": ("UUID x = UUID.fromString(p);\n@SINKS@", ""),
    "enum_name": ("String x = Kind.valueOf(p).name();\n@SINKS@", ""),
    "enum_text": ("String x = Kind.valueOf(p.toUpperCase()).toString().toLowerCase();\n@SINKS@", ""),
    "enum_variable": ("Kind x = Kind.valueOf(p);\n@SINKS@", ""),
    "enum_by_class": ("Kind x = Enum.valueOf(Kind.class, p);\n@SINKS@", ""),
    "placeholders": ("String x = String.join(\",\", Collections.nCopies(p.length(), \"?\"));\n@SINKS@", ""),
    "stream_placeholders": (
        "List<String> ids = Arrays.asList(p.split(\",\"));\nString x = ids.stream().map(id -> \"?\").collect(Collectors.joining(\",\"));\n@SINKS@",
        "",
    ),
    "repeated_placeholders": ("String x = \"?,\".repeat(p.length());\n@SINKS@", ""),
    "constant": ("String x = \"d\";\n@SINKS@", ""),
    "constant_parts": ("String x = TABLE + \"_\" + App.TABLE + this.TABLE;\n@SINKS@", ""),
    "constant_appended": ("String x = \"d\";\nx += \" DESC\";\n@SINKS@", ""),
    "overwritten": ("String x = p;\nx = \"d\";\n@SINKS@", ""),
    "branches_of_constants": ("String x;\nif (on) { x = \"a\"; } else { x = \"b\"; }\n@SINKS@", ""),
    "constant_changed_in_loop": (
        "String x = \"a\";\nfor (int i = 0; i < 3; i++) {\n@SINKS@\n    x = \"b\";\n}",
        "",
    ),
    "rejected_in_loop": (
        "String x = p;\nwhile (true) {\n    if (ALLOWED.contains(x)) { break; }\n    x = r.getParameter(\"next\");\n}\n@SINKS@",
        "",
    ),
    "nested_check": (
        "String x = p;\nif (on) {\n    if (!ALLOWED.contains(x)) { return; }\n} else {\n    x = \"d\";\n}\n@SINKS@",
        "",
    ),
}


UNSAFE = {
    "direct": ("String x = p;\n@SINKS@", ""),
    "check_only_logs": (
        "String x = p;\nif (!ALLOWED.contains(x)) { System.out.println(x); }\n@SINKS@",
        "",
    ),
    "check_of_other_variable": (
        "String x = p;\nif (!ALLOWED.contains(q)) { return; }\n@SINKS@",
        "",
    ),
    "check_reversed": ("String x = p;\nif (ALLOWED.contains(x)) { return; }\n@SINKS@", ""),
    "use_in_failing_branch": (
        "String x = p;\nif (!ALLOWED.contains(x)) {\n@SINKS@\n    return;\n}",
        "",
    ),
    "use_before_check": ("String x = p;\n@SINKS@\nif (!ALLOWED.contains(x)) { return; }", ""),
    "reassigned_after_check": (
        "String x = p;\nif (!ALLOWED.contains(x)) { return; }\nx = q;\n@SINKS@",
        "",
    ),
    "extended_after_check": (
        "String x = p;\nif (!ALLOWED.contains(x)) { return; }\nx += q;\n@SINKS@",
        "",
    ),
    "reassigned_inside_check": (
        "String x = p;\nif (ALLOWED.contains(x)) {\n    x = q;\n@SINKS@\n}",
        "",
    ),
    "check_in_one_branch": (
        "String x = p;\nif (on) {\n    if (!ALLOWED.contains(x)) { return; }\n}\n@SINKS@",
        "",
    ),
    "or_instead_of_and": (
        "String x = p;\nif (on || ALLOWED.contains(x)) {\n@SINKS@\n}",
        "",
    ),
    "and_instead_of_or": (
        "String x = p;\nif (x == null && !ALLOWED.contains(x)) { return; }\n@SINKS@",
        "",
    ),
    "check_lost_in_condition": (
        "String x = p;\nif (ALLOWED.contains(x) & (x = q) != null) {\n@SINKS@\n}",
        "",
    ),
    "check_in_lambda": (
        "String x = p;\nRunnable check = () -> { if (!ALLOWED.contains(x)) { return; } };\ncheck.run();\n@SINKS@",
        "",
    ),
    "check_in_loop_that_may_not_run": (
        "String x = p;\nfor (int i = 0; i < n; i++) {\n    if (!ALLOWED.contains(x)) { return; }\n}\n@SINKS@",
        "int n;",
    ),
    "check_before_loop_reassigns": (
        "String x = p;\nif (!ALLOWED.contains(x)) { return; }\nwhile (on) {\n@SINKS@\n    x = q;\n}",
        "",
    ),
    "number_then_loop_reassigns": (
        "String x = String.valueOf(Integer.parseInt(p));\nwhile (on) {\n@SINKS@\n    x = q;\n}",
        "",
    ),
    "break_keeps_input": (
        "String x = p;\nwhile (true) {\n    if (on) { break; }\n    if (ALLOWED.contains(x)) { break; }\n    x = \"a\";\n}\n@SINKS@",
        "",
    ),
    "continue_skips_check": (
        "String x = \"a\";\nfor (int i = 0; i < 2; i++) {\n@SINKS@\n    x = p;\n    if (on) { continue; }\n    x = \"b\";\n}",
        "",
    ),
    "labeled_break_skips_check": (
        "String x = p;\nouter:\nwhile (true) {\n    while (true) {\n        if (on) { break outer; }\n        if (ALLOWED.contains(x)) { break outer; }\n    }\n}\n@SINKS@",
        "",
    ),
    "do_while_runs_first": (
        "String x = p;\ndo {\n@SINKS@\n} while (!ALLOWED.contains(x));",
        "",
    ),
    "failed_check_is_caught": (
        "String x = p;\ntry {\n    if (!ALLOWED.contains(x)) { throw new IllegalArgumentException(); }\n} catch (IllegalArgumentException e) {\n    System.out.println(\"bad\");\n}\n@SINKS@",
        "",
    ),
    "failed_parse_is_caught": (
        "String x = p;\ntry {\n    x = String.valueOf(Integer.parseInt(x));\n} catch (NumberFormatException e) {\n    System.out.println(\"bad\");\n}\n@SINKS@",
        "",
    ),
    "input_seen_in_catch": (
        "String x = \"a\";\ntry {\n    x = p;\n    x = String.valueOf(Integer.parseInt(x));\n} catch (NumberFormatException e) {\n@SINKS@\n}",
        "",
    ),
    "input_seen_in_finally": (
        "String x = \"a\";\ntry {\n    x = p;\n    x = String.valueOf(Integer.parseInt(x));\n} finally {\n@SINKS@\n}",
        "",
    ),
    "finally_reassigns": (
        "String x = \"a\";\ntry {\n    x = \"b\";\n} finally {\n    x = p;\n}\n@SINKS@",
        "",
    ),
    "break_through_finally": (
        "String x = \"a\";\nwhile (true) {\n    try { break; } finally { x = p; }\n}\n@SINKS@",
        "",
    ),
    "equals_ignore_case": ("String x = p;\nif (\"a\".equalsIgnoreCase(x)) {\n@SINKS@\n}", ""),
    "check_of_changed_text": ("String x = p;\nif (!ALLOWED.contains(x.trim())) { return; }\n@SINKS@", ""),
    "open_pattern": ("String x = p;\nif (!x.matches(\"[a-z]+.*\")) { return; }\n@SINKS@", ""),
    "open_pattern_find": (
        "String x = p;\nif (!java.util.regex.Pattern.compile(\"[a-z]+\").matcher(x).find()) { return; }\n@SINKS@",
        "",
    ),
    "starts_with": ("String x = p;\nif (!x.startsWith(\"a\")) { return; }\n@SINKS@", ""),
    "not_equal": ("String x = p;\nif (\"a\".equals(x)) { return; }\n@SINKS@", ""),
    "shadowed_by_field": (
        "String x = p;\nif (!ALLOWED.contains(this.x)) { return; }\n@SINKS@",
        "private String x = \"a\";",
    ),
    "shadowed_by_lambda_parameter": (
        "String x = p;\nboolean ok = List.of(\"a\").stream().allMatch(y -> ALLOWED.contains(y));\nif (!ok) { return; }\n@SINKS@",
        "",
    ),
    "other_block_same_name": (
        "{\n    String x = \"a\";\n    System.out.println(x);\n}\n{\n    String x = p;\n@SINKS@\n}",
        "",
    ),
    "switch_keeps_input": (
        "String x = p;\nswitch (x) {\n    case \"a\":\n        x = \"name\";\n        break;\n    default:\n        break;\n}\n@SINKS@",
        "",
    ),
    "switch_without_default": (
        "String x = p;\nswitch (q) {\n    case \"a\":\n        x = \"name\";\n        break;\n    case \"b\":\n        x = \"age\";\n        break;\n}\n@SINKS@",
        "",
    ),
    "switch_falls_into_case": (
        "String x = p;\nswitch (x) {\n    default:\n        System.out.println(\"other\");\n    case \"a\":\n@SINKS@\n}",
        "",
    ),
    "switch_default_label": (
        "String x = p;\nswitch (x) {\n    case \"a\":\n        break;\n    default:\n@SINKS@\n}",
        "",
    ),
    "arrow_switch_keeps_input": (
        "String x;\nswitch (p) {\n    case \"a\" -> x = \"name\";\n    default -> x = p;\n}\n@SINKS@",
        "",
    ),
    "switch_value_keeps_input": (
        "String x = switch (p) {\n    case \"a\" -> \"name\";\n    default -> p;\n};\n@SINKS@",
        "",
    ),
    "switch_yields_input": (
        "String x = switch (p) {\n    case \"a\" -> \"name\";\n    default -> { String t = p.trim(); yield t; }\n};\n@SINKS@",
        "",
    ),
    "ternary_reversed": ("String x = ALLOWED.contains(p) ? \"a\" : p;\n@SINKS@", ""),
    "ternary_checks_other": ("String x = ALLOWED.contains(q) ? p : \"a\";\n@SINKS@", ""),
    "lookup_default_is_input": ("String x = COLUMNS.getOrDefault(p, p);\n@SINKS@", ""),
    "allowlist_gets_input": (
        "NAMES.add(q);\nString x = p;\nif (!NAMES.contains(x)) { return; }\n@SINKS@",
        "private static final Set<String> NAMES = new HashSet<>(Set.of(\"a\"));",
    ),
    "allowlist_not_private": (
        "String x = p;\nif (!NAMES.contains(x)) { return; }\n@SINKS@",
        "public static final Set<String> NAMES = new HashSet<>(Set.of(\"a\"));",
    ),
    "allowlist_handed_out": (
        "fill(NAMES);\nString x = p;\nif (!NAMES.contains(x)) { return; }\n@SINKS@",
        "private static final Set<String> NAMES = new HashSet<>(Set.of(\"a\"));\nvoid fill(Set<String> names) { names.add(\"b\"); }",
    ),
    "allowlist_from_input": (
        "Set<String> names = Set.of(q);\nString x = p;\nif (!names.contains(x)) { return; }\n@SINKS@",
        "",
    ),
    "allowlist_reassigned": (
        "Set<String> names = Set.of(\"a\");\nnames = Set.of(q);\nString x = p;\nif (!names.contains(x)) { return; }\n@SINKS@",
        "",
    ),
    "allowlist_field_reassigned": (
        "names = Set.of(q);\nString x = p;\nif (!names.contains(x)) { return; }\n@SINKS@",
        "private static Set<String> names = Set.of(\"a\");",
    ),
    "allowlist_field_injected": (
        "String x = p;\nif (!names.contains(x)) { return; }\n@SINKS@",
        "Set<String> names = Set.of(\"a\");",
    ),
    "allowlist_with_comparator": (
        "String x = p;\nif (!NAMES.contains(x)) { return; }\n@SINKS@",
        "private static final Set<String> NAMES = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);\nstatic { NAMES.add(\"a\"); }",
    ),
    "allowlist_anonymous_class": (
        "String x = p;\nif (!NAMES.contains(x)) { return; }\n@SINKS@",
        "private static final Set<String> NAMES = new HashSet<>() { public boolean contains(Object o) { return true; } };",
    ),
    "allowlist_unknown": (
        "String x = p;\nif (!names.contains(x)) { return; }\n@SINKS@",
        "private final Set<String> names = load();\nstatic Set<String> load() { return null; }",
    ),
    "allowlist_parameter_shadows": (
        "String x = p;\nif (!allowed(Set.of(q), x)) { return; }\n@SINKS@",
        "boolean allowed(Set<String> ALLOWED, String v) { return ALLOWED.contains(v); }",
    ),
    "own_equals": (
        "Name x = new Name(p);\nif (!x.equals(\"a\")) { return; }\n@SINKS@",
        "static class Name { String v; Name(String v) { this.v = v; } public boolean equals(Object o) { return true; } }",
    ),
    "number_cast_to_char": ("String x = \"\" + (char) Integer.parseInt(p);\n@SINKS@", ""),
    "number_in_base_36": ("String x = Long.toString(Long.parseLong(p), 36);\n@SINKS@", ""),
    "char_moved_by_number": (
        "char x = 'a';\nx += Integer.parseInt(p);\n@SINKS@",
        "",
    ),
    "input_appended_to_number": ("String x = Integer.parseInt(p) + q;\n@SINKS@", ""),
    "input_formatted": ("String x = String.format(\"%d %s\", Integer.parseInt(p), q);\n@SINKS@", ""),
    "joined_input": ("String x = String.join(\",\", Collections.nCopies(2, p));\n@SINKS@", ""),
    "stream_keeps_input": (
        "List<String> ids = Arrays.asList(p.split(\",\"));\nString x = ids.stream().map(id -> id).collect(Collectors.joining(\",\"));\n@SINKS@",
        "",
    ),
    "augmented": ("String x = \"a\";\nx += p;\n@SINKS@", ""),
    "augmented_input": ("String x = p;\nx += \" DESC\";\n@SINKS@", ""),
}


@pytest.mark.parametrize("body, fields", cases(SAFE))
def test_safe_value_is_quiet(tmp_path, body, fields):
    assert reported(scan(tmp_path, body, fields)) == set()


@pytest.mark.parametrize("body, fields", cases(UNSAFE))
def test_unsafe_value_is_reported(tmp_path, body, fields):
    assert reported(scan(tmp_path, body, fields)) == RULES


OWN_TYPES = {
    "set": (
        "Set.java",
        "package app;\nclass Set<T> { static <T> Set<T> of(T... v) { return new Set<>(); } boolean contains(Object o) { return true; } }\n",
        'Set<String> names = Set.of("a");\nString x = p;\nif (!names.contains(x)) { return; }\n@SINKS@',
    ),
    "integer": (
        "Integer.java",
        "package app;\nclass Integer { static String parseInt(String v) { return v; } }\n",
        "String x = Integer.parseInt(p);\n@SINKS@",
    ),
    "uuid": (
        "UUID.java",
        "package app;\nclass UUID { static String fromString(String v) { return v; } }\n",
        "String x = UUID.fromString(p);\n@SINKS@",
    ),
    "objects": (
        "Objects.java",
        "package app;\nclass Objects { static boolean equals(Object a, Object b) { return true; } }\n",
        'String x = p;\nif (!Objects.equals(x, "a")) { return; }\n@SINKS@',
    ),
}


@pytest.mark.parametrize("name, source, body", cases(OWN_TYPES))
def test_project_class_with_a_library_name_proves_nothing(tmp_path, name, source, body):
    assert reported(scan(tmp_path, body, files={name: source})) == RULES


@pytest.mark.parametrize("name, source, body", cases(OWN_TYPES))
def test_the_library_class_itself_is_trusted(tmp_path, name, source, body):
    assert reported(scan(tmp_path, body)) == set()


def test_nested_class_with_a_library_name_proves_nothing(tmp_path):
    fields = "static class Integer { static String parseInt(String v) { return v; } }"
    findings = scan(tmp_path, "String x = Integer.parseInt(p);\n@SINKS@", fields)
    assert reported(findings) == RULES


def test_imported_class_with_a_library_name_proves_nothing(tmp_path):
    body = 'Set<String> names = Set.of("a");\nString x = p;\nif (!names.contains(x)) { return; }\n@SINKS@'
    findings = scan(tmp_path, body, imports="com.acme.Set")
    assert reported(findings) == RULES


def test_type_parameter_with_a_library_name_proves_nothing(tmp_path):
    fields = "<Long> Long pick(Object value) { return (Long) value; }"
    findings = scan(tmp_path, "Long x = pick(p);\n@SINKS@", fields)
    assert "SKY-D211" in reported(findings)


SPRING = """\
package app;

import java.util.UUID;
import org.springframework.web.bind.annotation.*;

@RestController
public class App {
    private final Statement statement;

    enum Kind { A, B }

    @GetMapping("/items")
    public String items(@PARAMETER@) throws Exception {
        return statement.executeQuery("SELECT * FROM t ORDER BY " + @VALUE@).toString();
    }
}
"""


def scan_spring(tmp_path, parameter, value="x", files=None):
    source = SPRING.replace("@PARAMETER@", parameter).replace("@VALUE@", value)
    return reported(scan_source(tmp_path, source, files))


@pytest.mark.parametrize(
    "parameter, value",
    [
        ("@RequestParam int x", "x"),
        ("@RequestParam(defaultValue = \"0\") int x", "x * 20"),
        ("@RequestParam long x", "x"),
        ("@PathVariable Long x", "x"),
        ("@PathVariable UUID x", "x"),
        ("@RequestParam boolean x", "x"),
        ("@RequestParam Kind x", "x"),
        ("@RequestParam Kind x", "x.name()"),
        ("Integer x", "x.toString()"),
    ],
)
def test_spring_parameter_that_cannot_hold_text_is_quiet(tmp_path, parameter, value):
    assert scan_spring(tmp_path, parameter, value) == set()


@pytest.mark.parametrize(
    "parameter, value",
    [
        ("@RequestParam String x", "x"),
        ("@RequestParam String[] x", "x[0]"),
        ("@RequestParam List<Integer> x", "x"),
        ("@RequestParam Sort x", "x"),
        ("@RequestParam int page, @RequestParam String x", "page + x"),
        ("@RequestParam char x", "x"),
        ("@RequestBody Item x", "x.name()"),
    ],
)
def test_spring_parameter_that_can_hold_text_is_reported(tmp_path, parameter, value):
    assert scan_spring(tmp_path, parameter, value) == {"SKY-D211"}


@pytest.mark.parametrize(
    "source, expected",
    [
        ("package app;\npublic enum Sort { NAME, AGE }\n", set()),
        (
            "package app;\npublic enum Sort { NAME; public String toString() { return custom; } static String custom; }\n",
            {"SKY-D211"},
        ),
        ("package app;\npublic class Sort { String name; }\n", {"SKY-D211"}),
    ],
)
def test_enum_of_another_file_is_recognized(tmp_path, source, expected):
    files = {"Sort.java": source}
    assert scan_spring(tmp_path, "@RequestParam Sort x", "x", files) == expected


FILE_SINK = "new java.io.FileInputStream(x).read();"
PATH_IMPORTS = "java.nio.file.*;\nimport java.io.File"


SAFE_PATHS = {
    "path_prefix": (
        'Path f = Paths.get("/srv").resolve(p).normalize();\nif (!f.startsWith("/srv")) { return; }\nString x = f.toString();'
    ),
    "checked_path_in_other_forms": (
        'Path f = Paths.get("/srv").resolve(p).normalize();\nif (!f.startsWith("/srv")) { return; }\nFile x = f.toAbsolutePath().toFile();'
    ),
    "text_prefix_with_separator": (
        'String x = new File("/srv", p).getCanonicalPath();\nif (!x.startsWith("/srv/")) { return; }'
    ),
    "number_as_name": 'String x = "/srv/" + Integer.parseInt(p) + ".txt";',
}

UNSAFE_PATHS = {
    "never_checked": (
        'String x = Paths.get("/srv").resolve(p).normalize().toString();'
    ),
    "check_only_logs": (
        'Path f = Paths.get("/srv").resolve(p).normalize();\nif (!f.startsWith("/srv")) { System.out.println(f); }\nString x = f.toString();'
    ),
    "not_normalized": (
        'Path f = Paths.get("/srv").resolve(p);\nif (!f.startsWith("/srv")) { return; }\nString x = f.toString();'
    ),
    "text_prefix_without_separator": (
        'String x = new File("/srv", p).getCanonicalPath();\nif (!x.startsWith("/srv")) { return; }'
    ),
    "text_prefix_is_root": (
        'String x = new File("/srv", p).getCanonicalPath();\nif (!x.startsWith("/")) { return; }'
    ),
    "checked_path_gets_more_input": (
        'Path f = Paths.get("/srv").resolve(p).normalize();\nif (!f.startsWith("/srv")) { return; }\nString x = f.toString() + q;'
    ),
    "checked_path_is_replaced": (
        'Path f = Paths.get("/srv").resolve(p).normalize();\nif (!f.startsWith("/srv")) { return; }\nf = Paths.get(q);\nString x = f.toString();'
    ),
}


@pytest.mark.parametrize("body", cases({k: (v,) for k, v in SAFE_PATHS.items()}))
def test_checked_path_is_quiet(tmp_path, body):
    findings = scan(tmp_path, f"{body}\n{FILE_SINK}", imports=PATH_IMPORTS)
    assert "SKY-D215" not in {finding["rule_id"] for finding in findings}


@pytest.mark.parametrize("body", cases({k: (v,) for k, v in UNSAFE_PATHS.items()}))
def test_unchecked_path_is_reported(tmp_path, body):
    findings = scan(tmp_path, f"{body}\n{FILE_SINK}", imports=PATH_IMPORTS)
    assert "SKY-D215" in {finding["rule_id"] for finding in findings}


@pytest.mark.parametrize(
    "body, is_reported",
    [
        ('String x = "http://api.example.com/items/" + Integer.parseInt(p);', False),
        ('String x = ALLOWED.contains(p) ? "http://" + p + "/" : "http://a/";', False),
        ('String x = "http://api.example.com/";\nx += p;', False),
        # A number in the place of the host is an address: 2130706433 is 127.0.0.1.
        ('String x = "http://" + Integer.parseInt(p) + "/";', True),
        ('int n = Integer.parseInt(p);\nString x = "http://10.0.0." + n;', True),
        ('String x = String.format("http://%d/", Long.parseLong(p));', True),
        ('String h = String.valueOf(Long.parseLong(p));\nString x = "http://" + h;', True),
        ('String x = "";\nif (on) { x = "http://a/" + p; }\nx = x + q;', True),
        ('String x = "http://";\nx += p;', True),
    ],
)
def test_host_of_a_request(tmp_path, body, is_reported):
    findings = scan(tmp_path, f"{body}\nnew java.net.URL(x).openStream();")
    assert ("SKY-D216" in {finding["rule_id"] for finding in findings}) == is_reported


@pytest.mark.parametrize(
    "body, is_reported",
    [
        ("ALLOWED.contains(p) && run(p)", False),
        ("!ALLOWED.contains(p) || run(p)", False),
        ("ALLOWED.contains(p) ? run(p) : false", False),
        ("ALLOWED.contains(p) || run(p)", True),
        ("run(p) && ALLOWED.contains(p)", True),
        ("ALLOWED.contains(q) && run(p)", True),
        ("ALLOWED.contains(p) ? false : run(p)", True),
    ],
)
def test_check_and_use_in_one_expression(tmp_path, body, is_reported):
    body = body.replace("run(p)", "Runtime.getRuntime().exec(p).isAlive()")
    findings = scan(tmp_path, f"boolean done = {body};")
    assert ("SKY-D212" in reported(findings)) == is_reported
