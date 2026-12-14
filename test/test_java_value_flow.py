"""Follow request data through the statements of a method.

Each table holds programs that are reported, or programs that look like them and
are harmless. ``EXEC`` stands for a command that runs ``x``.
"""

import pytest

pytest.importorskip("tree_sitter_java")

from skylos.visitors.languages.java import scan_java_file

PROGRAM = """\
package app;

import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.util.*;
import javax.servlet.http.*;

public class App extends HttpServlet {
    private static final Set<String> ALLOWED = Set.of("a", "b");
    private boolean on;
    private String x;
    private int count;
    @FIELDS@

    protected void doGet(HttpServletRequest r, HttpServletResponse res) throws Exception {
        String p = r.getParameter("v");
        String q = r.getParameter("w");
        @BODY@
    }
}
"""

REPORTED_VALUES = {
    "minus_division": (
        "SKY-D212",
        'int n = -7; String x = "a"; if (n / 2 == -3) { x = p; } EXEC',
    ),
    "modulo": (
        "SKY-D212",
        'int n = -7; String x = "a"; if (n % 2 == -1) { x = p; } EXEC',
    ),
    "overflow": (
        "SKY-D212",
        'int n = 2147483647; String x = "a"; if (n + 1 < 0) { x = p; } EXEC',
    ),
    "char_sum": (
        "SKY-D212",
        'String x = "a"; if (\'a\' + 1 == 98) { x = p; } EXEC',
    ),
    "char_number": (
        "SKY-D212",
        'String x = "a"; if (\'a\' == 97) { x = p; } EXEC',
    ),
    "string_identity": (
        "SKY-D212",
        'String a = "a"; String b = a + "b"; String x = "a"; if (b != "ab") { '
        "x = p; } EXEC",
    ),
    "boolean_text": (
        "SKY-D212",
        'String b = "" + true; String x = "a"; if (b.equals("true")) { x = p; } '
        "EXEC",
    ),
    "arithmetic": (
        "SKY-D212",
        'int n = 86; String x; if ((7 * 42) - n > 200) x = p; else x = "a"; EXEC',
    ),
    "switch_char": (
        "SKY-D212",
        'String g = "ABC"; String x; switch (g.charAt(0)) { case \'A\': x = p; '
        'break; case \'B\': x = "bob"; break; default: x = "a"; } EXEC',
    ),
    "loop_changes_a_later_use": (
        "SKY-D212",
        'String x = "a"; String y = "a"; String z = "a"; while (on) { x = y; '
        "y = z; z = p; } EXEC",
    ),
    "nested_loop_feeds_itself": (
        "SKY-D212",
        'String x = "a"; String y = "a"; while (on) { while (count > 1) { x = y; '
        "y = p; } } EXEC",
    ),
    "nested_loop_reads_the_outer_one": (
        "SKY-D212",
        'String x = "a"; while (on) { for (int i = 0; i < 3; i++) { EXEC } '
        "x = p; }",
    ),
    "loop_checks_after_use": (
        "SKY-D212",
        'for (String x : r.getParameterValues("v")) { '
        "EXEC if (!ALLOWED.contains(x)) { continue; } }",
    ),
    "break_leaves_before_the_check": (
        "SKY-D212",
        "String x = p; while (true) { if (on) { break; } "
        "if (!ALLOWED.contains(x)) { return; } } EXEC",
    ),
    "labelled_break_leaves_before_the_reset": (
        "SKY-D212",
        "String x = p; all: while (on) { while (count > 1) { if (count > 2) { "
        'break all; } } x = "a"; } EXEC',
    ),
    "counter_decides": (
        "SKY-D212",
        'int n = 0; String x = "a"; while (on) { if (n == 2) { x = p; } n++; } '
        "EXEC",
    ),
    "counter_after_loop": (
        "SKY-D212",
        "int n = 0; for (int i = 0; i < 3; i++) { n = i; } "
        'String x = n == 0 ? "a" : p; EXEC',
    ),
    "finally_undoes_the_check": (
        "SKY-D212",
        "String x = p; try { if (!ALLOWED.contains(x)) { return; } } finally { "
        "x = q; } EXEC",
    ),
    "finally_runs_after_a_jump": (
        "SKY-D212",
        'String x = "a"; while (on) { try { break; } finally { x = p; } } EXEC',
    ),
    "value_from_inside_the_try": (
        "SKY-D212",
        'String x = "a"; try { x = p; foo(); x = "b"; } catch (Exception e) { '
        "EXEC }",
    ),
    "constant_set_in_the_try": (
        "SKY-D212",
        "int n = 0; try { n = 1; foo(); } catch (Exception e) { } "
        'String x = n == 0 ? "a" : p; EXEC',
    ),
    "constant_set_in_the_try_then_unknown": (
        "SKY-D212",
        "int n = 0; String x = p; try { foo(); n = 1; } catch (Exception e) { } "
        'if (n == 1) { x = "a"; } EXEC',
    ),
    "switch_falls_through": (
        "SKY-D212",
        "String x; switch (count) { case 1: x = p; case 2: foo(); break; "
        'default: x = "a"; } EXEC',
    ),
    "switch_on_a_constant_falls_through": (
        "SKY-D212",
        'String x = "a"; int n = 1; switch (n) { case 1: x = "b"; '
        "default: x = p; } EXEC",
    ),
    "assignment_inside_an_argument": (
        "SKY-D212",
        'String x = "a"; foo(x = p); EXEC',
    ),
    "chained_assignment": (
        "SKY-D212",
        'String x = "a"; String y = x = p; EXEC',
    ),
    "field_of_the_same_name_is_fixed": (
        "SKY-D212",
        'String x = p; this.x = "a"; EXEC',
    ),
    "field_through_this": (
        "SKY-D212",
        "this.x = p; Runtime.getRuntime().exec(this.x);",
    ),
    "field_set_by_another_method": (
        "SKY-D212",
        'count = 1; reset(); String x = count == 1 ? "a" : p; EXEC',
        "void reset() { count = 2; }",
    ),
    "lambda_has_its_own_statements": (
        "SKY-D212",
        "Runnable t = () -> { String x = p; EXEC };",
    ),
    "lambda_checks_something_else": (
        "SKY-D212",
        "String x = p; Runnable t = () -> { if (ALLOWED.contains(q)) { EXEC } };",
    ),
    "lambda_inside_a_condition": (
        "SKY-D212",
        'if (List.of("a").stream().anyMatch(v -> { String x = p; '
        "EXEC return true; })) { foo(); }",
    ),
    "lambda_fills_a_builder": (
        "SKY-D212",
        'StringBuilder sb = new StringBuilder(); List.of("a").forEach(v -> { '
        "sb.append(p); }); String x = sb.toString(); EXEC",
    ),
    "local_class_captures": (
        "SKY-D212",
        "final String x = p; new Thread() { public void run() { EXEC } "
        "}.start();",
    ),
    "local_class_of_a_servlet": (
        "SKY-D212",
        "foo(new HttpServlet() { "
        "protected void doPost(HttpServletRequest s, HttpServletResponse t) { "
        'String x = s.getParameter("a"); EXEC } });',
    ),
    "helper_returns_from_a_try": (
        "SKY-D212",
        "String x = help(p); EXEC",
        "String help(String s) { try { return s; } catch (Exception e) { "
        'return "a"; } }',
    ),
    "helper_returns_from_a_loop": (
        "SKY-D212",
        "String x = help(p); EXEC",
        "String help(String s) { for (int i = 0; i < 2; i++) { if (i == count) { "
        'return s; } } return "a"; }',
    ),
    "helper_returns_from_a_switch": (
        "SKY-D212",
        "String x = help(p); EXEC",
        "String help(String s) { switch (count) { case 1: return s; "
        'default: return "a"; } }',
    ),
    "helper_returns_from_a_synchronized_block": (
        "SKY-D212",
        "String x = help(p); EXEC",
        "String help(String s) { synchronized (this) { return s; } }",
    ),
    "helper_has_an_overload": (
        "SKY-D212",
        "String x = help(p); EXEC",
        'String help(String s) { return s; } String help(int n) { return "a"; }',
    ),
    "helper_returns_what_it_did_not_check": (
        "SKY-D212",
        "String x = help(p); EXEC",
        'private String help(String s) { if (ALLOWED.contains(s)) { return "a"; '
        "} return s; }",
    ),
    "list_in_a_loop": (
        "SKY-D212",
        "List<String> xs = new ArrayList<>(); while (on) { xs.add(p); } "
        "String x = xs.get(0); EXEC",
    ),
    "list_from_a_for_each": (
        "SKY-D212",
        "List<String> xs = new ArrayList<>(); xs.add(p); for (String x : xs) { "
        "EXEC }",
    ),
    "list_joined": (
        "SKY-D212",
        "List<String> xs = new ArrayList<>(); xs.add(p); "
        'String x = String.join(",", xs); EXEC',
    ),
    "list_copied": (
        "SKY-D212",
        "List<String> xs = new ArrayList<>(); xs.add(p); "
        "List<String> ys = new ArrayList<>(); ys.addAll(xs); "
        "String x = ys.get(0); EXEC",
    ),
    "list_from_collections_addall": (
        "SKY-D212",
        'List<String> xs = new ArrayList<>(); Collections.addAll(xs, "a", p); '
        "String x = xs.get(1); EXEC",
    ),
    "list_entry_moves_up": (
        "SKY-D212",
        'List<String> xs = new ArrayList<>(); xs.add("a"); xs.add(p); '
        "xs.remove(0); String x = xs.get(0); EXEC",
    ),
    "map_under_a_variable_key": (
        "SKY-D212",
        "Map<String, String> m = new HashMap<>(); m.put(q, p); "
        'String x = m.get("k"); EXEC',
    ),
    "map_values": (
        "SKY-D212",
        'Map<String, String> m = new HashMap<>(); m.put("k", p); '
        "for (String x : m.values()) { EXEC }",
    ),
    "array_element": (
        "SKY-D212",
        "String[] a = new String[2]; a[0] = p; String x = a[0]; EXEC",
    ),
    "builder_in_a_loop": (
        "SKY-D212",
        'StringBuilder sb = new StringBuilder("a"); while (on) { sb.append(p); } '
        "String x = sb.toString(); EXEC",
    ),
    "number_is_compared_with_the_host": (
        "SKY-D216",
        "String n = String.valueOf(Integer.parseInt(q)); "
        'if (!p.equals(n)) return; new URL("http://" + p + "/").openStream();',
    ),
}
QUIET_VALUES = {
    "minus_division": (
        "SKY-D212",
        'int n = -7; String x = "a"; if (n / 2 == -4) { x = p; } EXEC',
    ),
    "char_equal": (
        "SKY-D212",
        'String x = "a"; if (\'a\' == \'b\') { x = p; } EXEC',
    ),
    "arithmetic": (
        "SKY-D212",
        'int n = 106; String x; if ((7 * 42) - n > 200) x = p; else x = "a"; '
        "EXEC",
    ),
    "switch_char": (
        "SKY-D212",
        'String g = "ABC"; String x; switch (g.charAt(1)) { case \'A\': x = p; '
        'break; case \'B\': x = "bob"; break; default: x = p; } EXEC',
    ),
    "loop_checks_every_element": (
        "SKY-D212",
        'for (String x : r.getParameterValues("v")) { '
        "if (!ALLOWED.contains(x)) { continue; } EXEC }",
    ),
    "only_way_out_is_checked": (
        "SKY-D212",
        "String x = p; while (true) { if (ALLOWED.contains(x)) { break; } "
        'x = "a"; } EXEC',
    ),
    "counter_before_loop": (
        "SKY-D212",
        'int n = 0; String x = n == 0 ? "a" : p; while (on) { n++; } EXEC',
    ),
    "finally_sets_the_value": (
        "SKY-D212",
        'String x = p; try { foo(); } finally { x = "a"; } EXEC',
    ),
    "catch_after_a_fixed_try": (
        "SKY-D212",
        'String x = "a"; try { x = "b"; foo(); } catch (Exception e) { EXEC }',
    ),
    "switch_on_a_constant": (
        "SKY-D212",
        'String x; switch ("B".charAt(0)) { case \'A\': x = p; break; '
        'case \'B\': x = "b"; break; default: x = p; } EXEC',
    ),
    "assignment_inside_an_argument": (
        "SKY-D212",
        'String x = p; foo(x = "a"); EXEC',
    ),
    "field_of_the_same_name_is_replaced": (
        "SKY-D212",
        'String x = "a"; this.x = p; EXEC',
    ),
    "lambda_checks_what_it_captures": (
        "SKY-D212",
        "String x = p; Runnable t = () -> { if (ALLOWED.contains(x)) { EXEC } };",
    ),
    "lambda_has_a_parameter_of_that_name": (
        "SKY-D212",
        '{ String x = p; foo(x); } List.of("a").forEach(x -> { EXEC });',
    ),
    "return_inside_a_lambda": (
        "SKY-D212",
        "String x = help(p); EXEC",
        "String help(String s) { java.util.function.Supplier<String> t = () -> { "
        'return s; }; return "a"; }',
    ),
    "private_helper_picks_fixed_text": (
        "SKY-D212",
        "String x = help(p); EXEC",
        'private String help(String s) { if ("a".equals(s)) { return "name"; } '
        'return "age"; }',
    ),
    "helper_returns_what_it_checked": (
        "SKY-D212",
        "String x = help(p); EXEC",
        "private String help(String s) { if (ALLOWED.contains(s)) { return s; } "
        'return "a"; }',
    ),
    "list_entry_is_fixed": (
        "SKY-D212",
        'List<String> xs = new ArrayList<>(); xs.add("a"); xs.add(p); '
        "String x = xs.get(0); EXEC",
    ),
    "size_of_a_list": (
        "SKY-D212",
        "List<String> xs = new ArrayList<>(); xs.add(p); "
        'String x = "a" + xs.size(); EXEC',
    ),
    "other_map_entry": (
        "SKY-D212",
        'Map<String, String> m = new HashMap<>(); m.put("k", p); '
        'm.put("l", "a"); String x = m.get("l"); EXEC',
    ),
    "builder_is_emptied": (
        "SKY-D212",
        "StringBuilder sb = new StringBuilder(); sb.append(p); "
        'sb = new StringBuilder("a"); String x = sb.toString(); EXEC',
    ),
}

REPORTED_CHECKS = {
    "not_normalized": (
        "SKY-D215",
        'Path f = Paths.get("/srv", p); if (!f.startsWith("/srv")) return; '
        "Files.readString(f);",
    ),
    "wrong_way": (
        "SKY-D215",
        'Path f = Paths.get("/srv", p).normalize(); '
        'if (f.startsWith("/srv")) return; Files.readString(f);',
    ),
    "only_logged": (
        "SKY-D215",
        'Path f = Paths.get("/srv", p).normalize(); if (!f.startsWith("/srv")) { '
        "foo(); } Files.readString(f);",
    ),
    "or_other": (
        "SKY-D215",
        'Path f = Paths.get("/srv", p).normalize(); '
        'if (f.startsWith("/srv") || on) { Files.readString(f); }',
    ),
    "and_other_exits": (
        "SKY-D215",
        'Path f = Paths.get("/srv", p).normalize(); '
        'if (!f.startsWith("/srv") && on) { return; } Files.readString(f);',
    ),
    "inline_canonical_no_slash": (
        "SKY-D215",
        'File f = new File("/srv", p); '
        'if (!f.getCanonicalPath().startsWith("/srv")) throw new IOException(); '
        "new FileInputStream(f).read();",
    ),
    "inline_absolute_no_normalization": (
        "SKY-D215",
        'File f = new File("/srv", p); '
        'if (!f.getAbsolutePath().startsWith("/srv/")) throw new IOException(); '
        "new FileInputStream(f).read();",
    ),
    "inline_canonical_base_no_sep": (
        "SKY-D215",
        'File d = new File("/srv"); File f = new File(d, p); '
        "if (!f.getCanonicalPath().startsWith(d.getCanonicalPath())) throw new IOException(); "
        "new FileInputStream(f).read();",
    ),
    "parent_equals_not_normalized": (
        "SKY-D215",
        'Path d = Paths.get("/srv"); Path f = d.resolve(p); '
        "if (!d.equals(f.getParent())) return; Files.readString(f);",
    ),
    "parent_equals_reversed": (
        "SKY-D215",
        'Path d = Paths.get("/srv"); Path f = d.resolve(p).normalize(); '
        "if (d.equals(f.getParent())) return; Files.readString(f);",
    ),
    "reassigned": (
        "SKY-D215",
        'Path f = Paths.get("/srv", p).normalize(); '
        'if (!f.startsWith("/srv")) return; f = Paths.get(q); '
        "Files.readString(f);",
    ),
    "reassigned_in_loop": (
        "SKY-D215",
        'Path f = Paths.get("/srv", p).normalize(); '
        'if (!f.startsWith("/srv")) return; while (on) { Files.readString(f); '
        "f = Paths.get(q); }",
    ),
    "normalized_in_one_branch": (
        "SKY-D215",
        'Path f = Paths.get("/srv", p); if (on) { f = f.normalize(); } '
        'if (!f.startsWith("/srv")) return; Files.readString(f);',
    ),
    "check_in_lambda": (
        "SKY-D215",
        'Path f = Paths.get("/srv", p).normalize(); Runnable t = () -> { '
        'if (!f.startsWith("/srv")) return; }; Files.readString(f);',
    ),
    "url_protocol_only": (
        "SKY-D216",
        'URL u = new URL(p); if (!"https".equals(u.getProtocol())) return; '
        "u.openStream();",
    ),
    "url_host_of_input": (
        "SKY-D216",
        "URL u = new URL(p); if (!q.equals(u.getHost())) return; u.openStream();",
    ),
    "url_host_of_other": (
        "SKY-D216",
        "URL u = new URL(p); URL v = new URL(q); "
        'if (!"a.com".equals(v.getHost())) return; u.openStream();',
    ),
    "url_host_endswith": (
        "SKY-D216",
        'URL u = new URL(p); if (!u.getHost().endsWith("a.com")) return; '
        "u.openStream();",
    ),
    "redirect_half": (
        "SKY-D230",
        'String x = p; if (!x.startsWith("/")) return; res.sendRedirect(x);',
    ),
    "redirect_wrong_op": (
        "SKY-D230",
        'String x = p; if (!x.startsWith("/") && x.startsWith("//")) return; '
        "res.sendRedirect(x);",
    ),
    "redirect_other": (
        "SKY-D230",
        'String x = p; if (!x.startsWith("/") || q.startsWith("//")) return; '
        "res.sendRedirect(x);",
    ),
    "helper_not_checked": (
        "SKY-D215",
        "Files.readString(safe(p));",
        "Path safe(String n) throws IOException { "
        'Path f = Paths.get("/srv").resolve(n).normalize(); return f; }',
    ),
    "helper_checked_in_one_branch": (
        "SKY-D215",
        "Files.readString(safe(p));",
        "Path safe(String n) throws IOException { "
        'Path f = Paths.get("/srv").resolve(n).normalize(); if (on) { return f; '
        '} if (!f.startsWith("/srv")) { return null; } return f; }',
    ),
    "helper_overload_not_checked": (
        "SKY-D215",
        "Files.readString(safe(p));",
        "Path safe(String n) throws IOException { "
        'Path f = Paths.get("/srv").resolve(n).normalize(); '
        'if (!f.startsWith("/srv")) { return null; } return f; } '
        'Path safe(Object n) throws IOException { return Paths.get("" + n); }',
    ),
    "helper_checked_then_extended": (
        "SKY-D215",
        "Files.readString(safe(p).resolve(q));",
        "Path safe(String n) throws IOException { "
        'Path f = Paths.get("/srv").resolve(n).normalize(); '
        'if (!f.startsWith("/srv")) { return null; } return f; }',
    ),
    "helper_checked_string_extended": (
        "SKY-D215",
        "new FileInputStream(safe(p) + q).read();",
        "String safe(String n) throws IOException { "
        'String f = new File("/srv", n).getCanonicalPath(); '
        'if (!f.startsWith("/srv/")) { return null; } return f; }',
    ),
    "helper_url_host_is_input": (
        "SKY-D216",
        "new URL(url(p)).openStream();",
        'String url(String n) { return "https://" + n; }',
    ),
    "helper_url_one_branch": (
        "SKY-D216",
        "new URL(url(p)).openStream();",
        'String url(String n) { return on ? "https://a/" + n : n; }',
    ),
    "helper_html_one_branch": (
        "SKY-D226",
        "res.getWriter().print(clean(p));",
        "String clean(String n) { if (on) { return n; } "
        "return org.springframework.web.util.HtmlUtils.htmlEscape(n); }",
    ),
}
QUIET_CHECKS = {
    "startswith_exit": (
        "SKY-D215",
        'Path f = Paths.get("/srv", p).normalize(); '
        'if (!f.startsWith("/srv")) return; Files.readString(f);',
    ),
    "startswith_or_null": (
        "SKY-D215",
        'Path f = Paths.get("/srv", p).normalize(); '
        'if (f == null || !f.startsWith("/srv")) return; Files.readString(f);',
    ),
    "startswith_positive": (
        "SKY-D215",
        'Path f = Paths.get("/srv", p).normalize(); if (f.startsWith("/srv")) { '
        "Files.readString(f); }",
    ),
    "startswith_positive_and": (
        "SKY-D215",
        'Path f = Paths.get("/srv", p).normalize(); '
        'if (f.startsWith("/srv") && on) { Files.readString(f); }',
    ),
    "ternary": (
        "SKY-D215",
        'Path f = Paths.get("/srv", p).normalize(); '
        'String x = f.startsWith("/srv") ? Files.readString(f) : "";',
    ),
    "inline_canonical": (
        "SKY-D215",
        'File f = new File("/srv", p); '
        'if (!f.getCanonicalPath().startsWith("/srv/")) throw new IOException(); '
        "new FileInputStream(f).read();",
    ),
    "inline_canonical_base_sep": (
        "SKY-D215",
        'File d = new File("/srv"); File f = new File(d, p); '
        "if (!f.getCanonicalPath().startsWith(d.getCanonicalPath() + File.separator)) throw new IOException(); "
        "new FileInputStream(f).read();",
    ),
    "canonical_var": (
        "SKY-D215",
        'File f = new File("/srv", p); String c = f.getCanonicalPath(); '
        'if (!c.startsWith("/srv/")) throw new IOException(); '
        "new FileInputStream(f).read();",
    ),
    "parent_equals": (
        "SKY-D215",
        'Path d = Paths.get("/srv"); Path f = d.resolve(p).normalize(); '
        "if (!d.equals(f.getParent())) return; Files.readString(f);",
    ),
    "url_host_exit": (
        "SKY-D216",
        'URL u = new URL(p); if (!"a.com".equals(u.getHost())) return; '
        "u.openStream();",
    ),
    "url_host_positive": (
        "SKY-D216",
        'URL u = new URL(p); if ("a.com".equals(u.getHost())) { u.openStream(); '
        "}",
    ),
    "url_host_allowlist": (
        "SKY-D216",
        "URL u = new URL(p); if (!ALLOWED.contains(u.getHost())) return; "
        "u.openStream();",
    ),
    "url_host_or_protocol": (
        "SKY-D216",
        "URL u = new URL(p); "
        'if (!"https".equals(u.getProtocol()) || !"a.com".equalsIgnoreCase(u.getHost())) return; '
        "u.openStream();",
    ),
    "redirect_local": (
        "SKY-D230",
        'String x = p; if (!x.startsWith("/") || x.startsWith("//")) return; '
        "res.sendRedirect(x);",
    ),
    "redirect_local_positive": (
        "SKY-D230",
        'String x = p; if (x.startsWith("/") && !x.startsWith("//")) { '
        "res.sendRedirect(x); }",
    ),
    "redirect_host": (
        "SKY-D230",
        'if (!"a.com".equals(URI.create(p).getHost())) return; '
        "res.sendRedirect(p);",
    ),
    "helper_checked_path": (
        "SKY-D215",
        "Files.readString(safe(p));",
        "Path safe(String n) throws IOException { "
        'Path f = Paths.get("/srv").resolve(n).normalize(); '
        'if (!f.startsWith("/srv")) { throw new IOException(); } return f; }',
    ),
    "helper_checked_path_var": (
        "SKY-D215",
        "Path f = safe(p); Files.readString(f);",
        "Path safe(String n) throws IOException { try { "
        'Path f = Paths.get("/srv").resolve(n).normalize(); '
        'if (!f.startsWith("/srv")) { return null; } return f; } '
        "catch (Exception e) { return null; } }",
    ),
    "helper_checked_file": (
        "SKY-D215",
        "File f = safe(p); new FileInputStream(f).read();",
        'File safe(String n) throws IOException { File f = new File("/srv", n); '
        'if (!f.getCanonicalPath().startsWith("/srv/")) { '
        "throw new IOException(); } return f; }",
    ),
    "helper_url_host": (
        "SKY-D216",
        "new URL(url(p)).openStream();",
        'String url(String n) { return "https://api.example.com/" + n; }',
    ),
    "helper_html": (
        "SKY-D226",
        "res.getWriter().print(clean(p));",
        "String clean(String n) { "
        "return org.springframework.web.util.HtmlUtils.htmlEscape(n); }",
    ),
}


def scan(tmp_path, body, fields=""):
    source = PROGRAM.replace("@FIELDS@", fields).replace("@BODY@", body)
    source = source.replace("EXEC", "Runtime.getRuntime().exec(x);")
    path = tmp_path / "App.java"
    path.write_text(source, encoding="utf-8")
    return {finding["rule_id"] for finding in scan_java_file(str(path), {})[7]}


@pytest.mark.parametrize("name", [*REPORTED_VALUES, *REPORTED_CHECKS])
def test_request_data_that_reaches_the_sink_is_reported(tmp_path, name):
    rule, *program = {**REPORTED_VALUES, **REPORTED_CHECKS}[name]
    assert rule in scan(tmp_path, *program)


@pytest.mark.parametrize("name", [*QUIET_VALUES, *QUIET_CHECKS])
def test_harmless_look_alike_is_quiet(tmp_path, name):
    rule, *program = {**QUIET_VALUES, **QUIET_CHECKS}[name]
    assert rule not in scan(tmp_path, *program)
