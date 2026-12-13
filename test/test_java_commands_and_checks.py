"""Words, replaced text, checking methods and the arguments of commands.

``//~D211`` marks the line of an expected finding. Every other line is quiet.
"""

import re

import pytest

pytest.importorskip("tree_sitter_java")

from skylos.visitors.languages.java import scan_java_file

RULES = {"SKY-D211", "SKY-D212", "SKY-D215", "SKY-D216"}


PROJECTS = {
    "words_in_place": {
        "src/main/java/a/Z.java": """\
package a;
import java.util.*;
import java.util.regex.Pattern;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
@RestController
public class Z {
  JdbcTemplate jdbc;
  @GetMapping("/1") Object a1(@RequestParam String v) { if (!v.matches("[a-z_]+")) throw new IllegalArgumentException(); return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); }
  @GetMapping("/2") Object a2(@RequestParam String v) { if (!v.matches("[a-z_]+")) return null; return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); }
  @GetMapping("/3") Object a3(@RequestParam String v) { if (v.matches("[a-z_]+")) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } return null; }
  @GetMapping("/4") void a4(@RequestParam List<String> vs) { for (String v : vs) { if (!v.matches("[a-z_]+")) continue; jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } }
  @GetMapping("/5") Object a5(@RequestParam String v) { if (!v.matches("[a-z_]+")) return null; return jdbc.queryForList("SELECT * FROM t WHERE n = '" + v + "'"); }
  @GetMapping("/6") Object a6(@RequestParam String v) { if (v.matches("[a-z_]+")) return null; return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/7") Object a7(@RequestParam String v) { if (!v.matches("[a-z_ ]+")) return null; return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/8") Object a8(@RequestParam String v, @RequestParam String w) { if (!v.matches("[a-z_]+")) return null; return jdbc.queryForList("SELECT * FROM t ORDER BY " + w); } //~D211
  @GetMapping("/9") Object a9(@RequestParam String v, @RequestParam String w) { if (!v.matches("[a-z_]+")) return null; v = w; return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/10") Object b0(@RequestParam String v, @RequestParam String w) { if (!v.matches("[a-z_]+")) return null; return jdbc.queryForList("SELECT * FROM t ORDER BY " + v + w); } //~D211
  @GetMapping("/11") Object b1(@RequestParam String v) { if (!v.matches("[a-z_]+")) return null; String q = "SELECT * FROM t ORDER BY " + v; return jdbc.queryForList(q); }
  @GetMapping("/12") Object b2(@RequestParam String v) { if (!v.matches("[a-z_]+")) return null; return jdbc.queryForList(v); } //~D211
  @GetMapping("/13") Object b3(@RequestParam String v) { if (!v.matches("[a-z_]+")) { System.out.println("bad"); } return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/14") Object b4(@RequestParam String v) { if (!v.matches("[a-z_]+")) return null; String q = "SELECT * FROM t "; q += "ORDER BY " + v; return jdbc.queryForList(q); }
  @GetMapping("/15") Object b5(@RequestParam String v) { if (!v.matches("[a-z_]+")) return null; StringBuilder q = new StringBuilder("SELECT * FROM t ORDER BY "); q.append(v); return jdbc.queryForList(q.toString()); }
  @GetMapping("/16") Object b6(@RequestParam String v) { if (!v.matches("[a-z_]+")) return null; return jdbc.queryForList(String.format("SELECT * FROM t ORDER BY %s", v)); }
}
""",
    },
    "replaced": {
        "src/main/java/a/Z.java": """\
package a;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
@RestController
public class Z {
  JdbcTemplate jdbc;
  static final String BAD = "[^a-z]+";
  @GetMapping("/1") Object a1(@RequestParam String v) { String s = v.replaceAll("[^a-zA-Z0-9_]", ""); return jdbc.queryForList("SELECT * FROM t ORDER BY " + s); }
  @GetMapping("/2") Object a2(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replaceAll("[^a-zA-Z0-9_]+", "_")); }
  @GetMapping("/3") Object a3(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replaceAll("\\\\W", "")); }
  @GetMapping("/4") Object a4(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replaceAll("[^\\\\w]", "")); }
  @GetMapping("/5") Object a5(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replaceAll(BAD, "")); }
  @GetMapping("/6") Object a6(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replaceAll("'", "")); } //~D211
  @GetMapping("/7") Object a7(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t WHERE n = '" + v.replaceAll("'", "") + "'"); } //~D211
  @GetMapping("/8") Object a8(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replaceAll("[^a-z]", " ")); } //~D211
  @GetMapping("/9") Object a9(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replaceAll("[^a-z]", "$0")); } //~D211
  @GetMapping("/10") Object b0(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replaceFirst("[^a-z]", "")); } //~D211
  @GetMapping("/11") Object b1(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replace("[^a-z]", "")); } //~D211
  @GetMapping("/12") Object b2(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replaceAll("[a-z]", "")); } //~D211
  @GetMapping("/13") Object b3(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replaceAll("[^a-z]{2}", "")); } //~D211
  @GetMapping("/14") Object b4(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replaceAll("^[^a-z]", "")); } //~D211
  @GetMapping("/15") Object b5(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replaceAll("[^a-z]x", "")); } //~D211
  @GetMapping("/16") Object b6(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replaceAll("[^a-z' ]", "")); } //~D211
  @GetMapping("/17") Object b7(@RequestParam String v, @RequestParam String w) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replaceAll("[^a-z]", w)); } //~D211
  @GetMapping("/18") Object b8(@RequestParam String v, @RequestParam String w) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replaceAll(w, "")); } //~D211
  @GetMapping("/19") Object b9(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replaceAll("[^a-z]|x", "")); } //~D211
  @GetMapping("/20") Object c0(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replaceAll("[^a-z]", "").trim().toUpperCase()); }
  @GetMapping("/21") Object c1(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replaceAll("[^a-z]", "\\\\\\\\")); } //~D211
  @GetMapping("/22") Object c2(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replaceAll("[^a-z]*", "")); }
  @GetMapping("/23") Object c3(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replaceAll("[^a-z&&[^b]]", "")); } //~D211
  @GetMapping("/24") Object c4(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replaceAll("[^+-z]", "")); } //~D211
  @GetMapping("/25") Object c5(@RequestParam java.util.List<String> v) { v.replaceAll(x -> x + "'"); return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.get(0)); } //~D211
  @GetMapping("/26") Object c6(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replaceAll("[^a]b[c]", "")); } //~D211
  @GetMapping("/27") Object c7(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replaceAll("[^a-z]*?", "")); } //~D211
  @GetMapping("/28") Object c8(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + java.util.regex.Pattern.compile("[^a-z]").matcher(v).replaceAll("")); }
  @GetMapping("/29") Object c9(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + java.util.regex.Pattern.compile("[^a-z]", java.util.regex.Pattern.LITERAL).matcher(v).replaceAll("")); } //~D211
  @GetMapping("/30") Object d0(@RequestParam String v) { return jdbc.queryForList("SELECT * FROM t ORDER BY " + v.replaceAll("[^a-z]?", "")); } //~D211
}
""",
    },
    "builders": {
        "src/main/java/a/Z.java": """\
package a;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
@RestController
public class Z {
  JdbcTemplate jdbc;
  @GetMapping("/1") Object a1(@RequestParam String v, @RequestParam String w) { if (!v.matches("[a-z_]+")) return null; StringBuilder q = new StringBuilder("SELECT * FROM t ORDER BY "); q.append(v); q.append(w); return jdbc.queryForList(q.toString()); } //~D211
  @GetMapping("/2") Object a2(@RequestParam String v, @RequestParam String w) { if (!v.matches("[a-z_]+")) return null; StringBuilder q = new StringBuilder("SELECT * FROM t ORDER BY "); q.append(w); q.append(v); return jdbc.queryForList(q.toString()); } //~D211
  @GetMapping("/3") Object a3(@RequestParam String v, @RequestParam String w) { if (!v.matches("[a-z_]+")) return null; StringBuilder q = new StringBuilder("SELECT * FROM t ORDER BY "); q.append(v); StringBuilder p = q; p.append(w); return jdbc.queryForList(q.toString()); } //~D211
  @GetMapping("/4") Object a4(@RequestParam String v, @RequestParam String w) { if (!v.matches("[a-z_]+")) return null; StringBuilder q = new StringBuilder("SELECT * FROM t ORDER BY "); q.append(v); more(q, w); return jdbc.queryForList(q.toString()); } //~D211
  @GetMapping("/5") Object a5(@RequestParam String v, @RequestParam List<String> w) { if (!v.matches("[a-z_]+")) return null; StringBuilder q = new StringBuilder("SELECT * FROM t ORDER BY "); q.append(v); w.forEach(x -> q.append(w.get(0))); return jdbc.queryForList(q.toString()); } //~D211
  @GetMapping("/6") Object a6(@RequestParam String v, @RequestParam String w) { if (!v.matches("[a-z_]+")) return null; StringBuilder q = new StringBuilder("SELECT * FROM t ORDER BY "); q.append(v).append(" , ").append(w); return jdbc.queryForList(q.toString()); } //~D211
  @GetMapping("/7") Object a7(@RequestParam String v, @RequestParam String w) { if (!v.matches("[a-z_]+")) return null; StringBuilder q = new StringBuilder("SELECT * FROM t ORDER BY "); q.append(v); if (w.length() > 2) { q.append(w); } return jdbc.queryForList(q.toString()); } //~D211
  @GetMapping("/8") Object a8(@RequestParam String v) { if (!v.matches("[a-z_]+")) return null; StringBuilder q = new StringBuilder("SELECT * FROM t ORDER BY "); q.append(v).append(" DESC"); return jdbc.queryForList(q.toString()); }
  @GetMapping("/9") Object a9(@RequestParam String v, @RequestParam String w) { if (!v.matches("[a-z_]+")) return null; String q = "SELECT * FROM t ORDER BY "; q += v; q += w; return jdbc.queryForList(q); } //~D211
  @GetMapping("/10") Object b0(@RequestParam String v, @RequestParam String w) { if (!v.matches("[a-z_]+")) return null; String q = "SELECT * FROM t ORDER BY " + w; q += v; return jdbc.queryForList(q); } //~D211
  @GetMapping("/11") Object b1(@RequestParam List<String> vs) { String q = "SELECT * FROM t ORDER BY a"; for (String v : vs) { if (!v.matches("[a-z_]+")) continue; q += "," + v; } return jdbc.queryForList(q); }
  @GetMapping("/12") Object b2(@RequestParam List<String> vs) { String q = "SELECT * FROM t ORDER BY a"; for (String v : vs) { if (v.matches("[a-z_]+")) continue; q += "," + v; } return jdbc.queryForList(q); } //~D211
  @GetMapping("/13") Object b3(@RequestParam List<String> vs) { String q = "SELECT * FROM t ORDER BY a"; String l = "x"; for (String v : vs) { q += "," + l; l = v; } return jdbc.queryForList(q); } //~D211
  @GetMapping("/14") Object b4(@RequestParam String v, @RequestParam String w) { StringBuilder q = new StringBuilder("SELECT * FROM t ORDER BY "); for (int i = 0; i < 2; i++) { if (v.matches("[a-z_]+")) { q.append(v); } v = w; } return jdbc.queryForList(q.toString()); }
  @GetMapping("/15") Object b5(@RequestParam String v, @RequestParam String w) { if (!v.matches("[a-z_]+")) return null; StringBuilder q = new StringBuilder("SELECT * FROM t ORDER BY "); try { q.append(v); q.append(w); } catch (RuntimeException e) { } return jdbc.queryForList(q.toString()); } //~D211
  void more(StringBuilder q, String w) { q.append(w); }
}
""",
    },
    "checks": {
        "src/main/java/a/Guard.java": """\
package a;
public final class Guard {
  public static void name(String s) { if (!s.matches("[a-z]+")) { throw new IllegalArgumentException("bad"); } }
  public static void weak(String s) { if (!s.matches("[a-z]+")) { System.err.println("bad"); } }
}
""",
        "src/main/java/a/Z.java": """\
package a;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
@RestController
public class Z {
  JdbcTemplate jdbc;
  private void check(String s) { if (!s.matches("[a-z]+")) throw new IllegalArgumentException(); }
  private static void second(int n, String s) { if (!s.matches("[a-z]+")) { throw new IllegalArgumentException(); } }
  private void some(String s) { if (s.length() > 3 && !s.matches("[a-z]+")) throw new IllegalArgumentException(); }
  private void logs(String s) { if (!s.matches("[a-z]+")) System.err.println("x"); }
  private void early(String s) { if (s.isEmpty()) return; if (!s.matches("[a-z]+")) throw new IllegalArgumentException(); }
  private void swallows(String s) { try { if (!s.matches("[a-z]+")) throw new IllegalArgumentException(); } catch (RuntimeException e) { } }
  private void local(String s) { s = "abc"; if (!s.matches("[a-z]+")) throw new IllegalArgumentException(); }
  private void fixed(String s) { if (!java.util.Set.of("a", "b").contains(s)) throw new IllegalArgumentException(); }
  void open(String s) { if (!s.matches("[a-z]+")) throw new IllegalArgumentException(); }
  private void both(String s) { check(s); }
  private void asserts(String s) { assert s.matches("[a-z]+"); }
  @GetMapping("/1") Object a1(@RequestParam String v) { check(v); return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); }
  @GetMapping("/2") Object a2(@RequestParam String v) { second(1, v); return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); }
  @GetMapping("/3") Object a3(@RequestParam String v) { try { check(v); } catch (IllegalArgumentException e) { } return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/4") Object a4(@RequestParam String v) { some(v); return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/5") Object a5(@RequestParam String v) { logs(v); return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/6") Object a6(@RequestParam String v) { early(v); return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/7") Object a7(@RequestParam String v) { swallows(v); return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/8") Object a8(@RequestParam String v) { local(v); return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/9") Object a9(@RequestParam String v) { fixed(v); return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); }
  @GetMapping("/10") Object b0(@RequestParam String v) { Guard.name(v); return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); }
  @GetMapping("/11") Object b1(@RequestParam String v) { Guard.weak(v); return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/12") Object b2(@RequestParam String v, @RequestParam boolean q) { if (q) { check(v); } return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/13") Object b3(@RequestParam String v) { try { check(v); return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } catch (IllegalArgumentException e) { return null; } }
  @GetMapping("/14") Object b4(@RequestParam String v, @RequestParam String w) { check(v); v = w; return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/15") Object b5(@RequestParam String v, @RequestParam String w) { check(w); return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/16") Object b6(@RequestParam String v) { open(v); return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); }
  @GetMapping("/17") Object b7(@RequestParam String v) { asserts(v); return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/18") Object b8(@RequestParam String v) { Runnable r = () -> check(v); return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/19") Object b9(@RequestParam String v) { check(v.trim()); return jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
}
""",
    },
    "commands": {
        "src/main/java/a/Z.java": """\
package a;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
public class Z {
  @GetMapping("/1") void a1(@RequestParam String v) throws Exception { if (!v.matches("[a-z_]+")) return; Runtime.getRuntime().exec("ls " + v); }
  @GetMapping("/2") void a2(@RequestParam String v) throws Exception { if (!v.matches("[a-z_]+")) return; Runtime.getRuntime().exec(v); } //~D212
  @GetMapping("/3") void a3(@RequestParam String v) throws Exception { if (!v.matches("[a-z_]+")) return; Runtime.getRuntime().exec("sh -c " + v); } //~D212
  @GetMapping("/4") void a4(@RequestParam String v) throws Exception { if (!v.matches("[a-z_]+")) return; Runtime.getRuntime().exec(v + " -l"); } //~D212
  @GetMapping("/5") void a5(@RequestParam String v) throws Exception { if (!v.matches("[a-z_]+")) return; Runtime.getRuntime().exec("/opt/" + v + " -l"); } //~D212
  @GetMapping("/6") void a6(@RequestParam String v) throws Exception { if (!v.matches("[a-z_-]+")) return; Runtime.getRuntime().exec("find " + v); } //~D212
  @GetMapping("/7") void a7(@RequestParam String v) throws Exception { if (!v.matches("[a-z_-]+")) return; Runtime.getRuntime().exec("ls /data/" + v); } //~D212
  @GetMapping("/8") void a8(@RequestParam String v) throws Exception { Runtime.getRuntime().exec("ls " + v.replaceAll("[^a-z0-9]", "")); }
  @GetMapping("/9") void a9(@RequestParam String v) throws Exception { Runtime.getRuntime().exec("ls " + v); } //~D212
  @GetMapping("/10") void b0(@RequestParam String v) throws Exception { if (!v.matches("[a-z_]+")) return; Runtime.getRuntime().exec(new String[] {"sh", "-c", "ls " + v}); }
  @GetMapping("/11") void b1(@RequestParam String v) throws Exception { if (!v.matches("[a-z_]+")) return; Runtime.getRuntime().exec(new String[] {"sh", "-c", v}); } //~D212
  @GetMapping("/12") void b2(@RequestParam String v) throws Exception { if (!v.matches("[a-z_]+")) return; new ProcessBuilder("sh", "-c", "ls " + v).start(); }
  @GetMapping("/13") void b3(@RequestParam String v) throws Exception { if (!v.matches("[a-z_]+")) return; Runtime.getRuntime().exec("ls; " + v); } //~D212
  @GetMapping("/14") void b4(@RequestParam String v) throws Exception { if (!v.matches("[a-z_]+")) return; new ProcessBuilder("sh", "-c", "ls; " + v).start(); } //~D212
  @GetMapping("/15") void b5(@RequestParam String v) throws Exception { if (!v.matches("[a-z_]+")) return; new ProcessBuilder("bash", "-c", "ls $(" + v + ")").start(); } //~D212
  @GetMapping("/16") void b6(@RequestParam String v) throws Exception { if (!v.matches("[a-z_]+")) return; String c = "ls " + v; Runtime.getRuntime().exec(c); }
  @GetMapping("/17") void b7(@RequestParam String v) throws Exception { if (!v.matches("[a-z_]+")) return; new ProcessBuilder("sh", "-c", "ls " + v + " | " + v).start(); } //~D212
  @GetMapping("/18") void b8(@RequestParam String v) throws Exception { if (!v.matches("[a-z_]+")) return; Runtime.getRuntime().exec("sudo " + v); } //~D212
}
""",
    },
    "programs": {
        "src/main/java/a/Z.java": """\
package a;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
public class Z {
  static final String LS = "ls";
  static final String SH = "/bin/sh";
  static final String[] BASE = {"sh", "-c"};
  @GetMapping("/1") void a1(@RequestParam String v) throws Exception { new ProcessBuilder("ls", v).start(); }
  @GetMapping("/2") void a2(@RequestParam String v) throws Exception { Runtime.getRuntime().exec(new String[]{"ls", v}); }
  @GetMapping("/3") void a3(@RequestParam String v) throws Exception { new ProcessBuilder(List.of("ls", v)).start(); }
  @GetMapping("/4") void a4(@RequestParam String v) throws Exception { new ProcessBuilder(Arrays.asList("ls", "-l", v)).start(); }
  @GetMapping("/5") void a5(@RequestParam String v) throws Exception { ProcessBuilder pb = new ProcessBuilder("ls", v); pb.start(); }
  @GetMapping("/6") void a6(@RequestParam String v) throws Exception { new ProcessBuilder().command("ls", v).start(); }
  @GetMapping("/7") void a7(@RequestParam String v) throws Exception { String[] c = {"ls", v}; Runtime.getRuntime().exec(c); }
  @GetMapping("/8") void a8(@RequestParam String v) throws Exception { new ProcessBuilder(LS, v).start(); }
  @GetMapping("/9") void a9(@RequestParam String v) throws Exception { List<String> c = new ArrayList<>(); c.add("ls"); c.add(v); new ProcessBuilder(c).start(); }
  @GetMapping("/10") void b0(@RequestParam String v) throws Exception { new ProcessBuilder(v, "-l").start(); } //~D212
  @GetMapping("/11") void b1(@RequestParam String v) throws Exception { new ProcessBuilder("sh", "-c", v).start(); } //~D212
  @GetMapping("/12") void b2(@RequestParam String v) throws Exception { new ProcessBuilder("/bin/bash", "-c", "ls " + v).start(); } //~D212
  @GetMapping("/13") void b3(@RequestParam String v) throws Exception { new ProcessBuilder("cmd.exe", "/c", v).start(); } //~D212
  @GetMapping("/14") void b4(@RequestParam String v) throws Exception { new ProcessBuilder("powershell", "-Command", v).start(); } //~D212
  @GetMapping("/15") void b5(@RequestParam String v) throws Exception { new ProcessBuilder("env", "sh", "-c", v).start(); } //~D212
  @GetMapping("/16") void b6(@RequestParam String v) throws Exception { new ProcessBuilder("sudo", v).start(); } //~D212
  @GetMapping("/17") void b7(@RequestParam String v) throws Exception { new ProcessBuilder("python", "-c", v).start(); } //~D212
  @GetMapping("/18") void b8(@RequestParam String v) throws Exception { new ProcessBuilder(SH, "-c", v).start(); } //~D212
  @GetMapping("/19") void b9(@RequestParam String v) throws Exception { new ProcessBuilder("/opt/" + v, "-l").start(); } //~D212
  @GetMapping("/20") void c0(@RequestParam String v) throws Exception { String[] c = {"ls", v}; c[0] = "sh"; c[1] = "-c" + v; Runtime.getRuntime().exec(c); } //~D212
  @GetMapping("/21") void c1(@RequestParam String v) throws Exception { List<String> c = new ArrayList<>(); c.add("ls"); c.add(v); c.add(0, v); new ProcessBuilder(c).start(); } //~D212
  @GetMapping("/22") void c2(@RequestParam String v) throws Exception { List<String> c = new ArrayList<>(); c.add("sh"); c.add("-c"); c.add(v); new ProcessBuilder(c).start(); } //~D212
  @GetMapping("/23") void c3(@RequestParam String v) throws Exception { Runtime.getRuntime().exec(new String[]{"sh", "-c", v}); } //~D212
  @GetMapping("/24") void c4(@RequestParam String v) throws Exception { Runtime.getRuntime().exec("ls " + v); } //~D212
  @GetMapping("/25") void c5(@RequestParam String v, boolean w) throws Exception { String p = w ? "ls" : "sh"; new ProcessBuilder(p, "-c", v).start(); } //~D212
  @GetMapping("/26") void c6(@RequestParam String v) throws Exception { ProcessBuilder pb = new ProcessBuilder("ls", v); pb.command("sh", "-c", v); pb.start(); } //~D212
  @GetMapping("/27") void c7(@RequestParam String v) throws Exception { new ProcessBuilder("ls", v).command("sh", "-c", v).start(); } //~D212
  @GetMapping("/28") void c8(@RequestParam String v) throws Exception { List<String> c = List.of(v); new ProcessBuilder(c).start(); } //~D212
  @GetMapping("/29") void c9(@RequestParam String v, String p) throws Exception { new ProcessBuilder(p, v).start(); } //~D212
  @GetMapping("/30") void d0(@RequestParam String v) throws Exception { new ProcessBuilder("C:\\\\Windows\\\\System32\\\\CMD.EXE", "/c", v).start(); } //~D212
  @GetMapping("/31") void d1(@RequestParam String v) throws Exception { new ProcessBuilder("ssh", "host", v).start(); } //~D212
  @GetMapping("/32") void d2(@RequestParam String v) throws Exception { new ProcessBuilder("./run.sh", v).start(); }
  @GetMapping("/35") void d5(@RequestParam String v) throws Exception { new ProcessBuilder("sh", "/opt/run.sh", v).start(); }
  @GetMapping("/36") void d6(@RequestParam String v) throws Exception { new ProcessBuilder("python3", "job.py", "--name", v).start(); }
  @GetMapping("/37") void d7(@RequestParam String v) throws Exception { new ProcessBuilder("python3", v).start(); } //~D212
  @GetMapping("/38") void d8(@RequestParam String v) throws Exception { new ProcessBuilder("docker", "exec", "web", "sh", "-c", v).start(); } //~D212
  @GetMapping("/39") void d9(@RequestParam String v) throws Exception { new ProcessBuilder("sudo", "systemctl", "status", v).start(); }
  @GetMapping("/40") void e0(@RequestParam String v) throws Exception { new ProcessBuilder("run.bat", v).start(); } //~D212
  @GetMapping("/41") void e1(@RequestParam String v) throws Exception { List<String> c = new ArrayList<>(); fill(c); c.add("ls"); c.add(v); new ProcessBuilder(c).start(); } //~D212
  @GetMapping("/42") void e2(@RequestParam String v, boolean w) throws Exception { List<String> c = new ArrayList<>(); if (w) { c.add("sudo"); } c.add("ls"); c.add(v); new ProcessBuilder(c).start(); } //~D212
  @GetMapping("/43") void e3(@RequestParam String v) throws Exception { List<String> c = new ArrayList<>(); c.add("ls"); c.add(v); for (int i = 0; i < 2; i++) { new ProcessBuilder(c).start(); c.clear(); c.add("sh"); c.add("-c"); c.add(v); } } //~D212
  @GetMapping("/44") void e4(@RequestParam String v) throws Exception { String p = v; List<String> c = new ArrayList<>(); c.add(p); p = "ls"; new ProcessBuilder(c).start(); } //~D212
  @GetMapping("/45") void e5(@RequestParam String v) throws Exception { String p = "ls"; for (int i = 0; i < 2; i++) { new ProcessBuilder(p, v).start(); p = v; } } //~D212
  @GetMapping("/46") void e6(@RequestParam String v) throws Exception { String p = "ls"; for (int i = 0; i < 2; i++) { new ProcessBuilder(p, "-c", v).start(); p = "sh"; } } //~D212
  @GetMapping("/47") void e7(@RequestParam String v) throws Exception { new ProcessBuilder("sh", "-c", "grep \\"$1\\" f", "x", v).start(); }
  @GetMapping("/48") void e8(@RequestParam String v) throws Exception { String[] c = new String[] {"sh", "-c", v}; new ProcessBuilder(c).start(); } //~D212
  @GetMapping("/49") void e9(@RequestParam String v) throws Exception { run("ls", v); }
  @GetMapping("/50") void f0(@RequestParam String v) throws Exception { shell(v); }
  @GetMapping("/51") void f1(@RequestParam String v) throws Exception { if (!v.matches("[a-z]+")) return; text(v); }
  @GetMapping("/52") void f2(@RequestParam String v) throws Exception { if (!v.matches("[a-z]+")) return; whole(v); }
  @GetMapping("/53") void f3(@RequestParam String v) throws Exception { open(v); }
  void run(String p, String a) throws Exception { new ProcessBuilder(p, a).start(); }
  void shell(String a) throws Exception { new ProcessBuilder("sh", "-c", a).start(); } //~D212
  void text(String a) throws Exception { new ProcessBuilder("sh", "-c", "ls " + a).start(); }
  void whole(String a) throws Exception { new ProcessBuilder("sh", "-c", a).start(); } //~D212
  void open(String a) throws Exception { new ProcessBuilder("sh", "-c", "ls " + a).start(); } //~D212
  static void fill(List<String> c) { c.add("sh"); c.add("-c"); }
  @GetMapping("/33") void d3(@RequestParam String v) throws Exception { ProcessBuilder pb = new ProcessBuilder("ls"); pb.command().add(v); pb.start(); }
  @GetMapping("/34") void d4(@RequestParam String v) throws Exception { Runtime.getRuntime().exec("git", new String[]{"A=" + v}); } //~D212
}
""",
    },
    "concatenated_queries": {
        "src/main/java/a/Q.java": """\
package a;
import java.sql.*;
import javax.servlet.http.*;
public class Q extends HttpServlet {
  private Connection db; private String mode;
  void a1(HttpServletRequest r) throws Exception { String v = r.getParameter("v"); if (!v.matches("[a-z]+")) return; db.createStatement().executeQuery("SELECT * FROM t ORDER BY " + v); }
  void a2(HttpServletRequest r, String o) throws Exception { String v = r.getParameter("v"); if (!v.matches("[a-z]+")) return; db.createStatement().executeQuery("SELECT * FROM t ORDER BY " + v + o); } //~D211
  void a3(HttpServletRequest r) throws Exception { String v = r.getParameter("v"); if (!v.matches("[a-z]+")) return; db.createStatement().executeQuery("SELECT * FROM t ORDER BY " + v + mode); } //~D211
  void a4(HttpServletRequest r) throws Exception { String v = r.getParameter("v"); if (!v.matches("[a-z ]+")) return; db.createStatement().executeQuery("SELECT * FROM t ORDER BY " + v); } //~D211
  void a5(HttpServletRequest r) throws Exception { String v = r.getParameter("v"); if (v.matches("[a-z]+")) { log("x"); } db.createStatement().executeQuery("SELECT * FROM t ORDER BY " + v); } //~D211
  void a6(HttpServletRequest r) throws Exception { String v = r.getParameter("v"), w = r.getParameter("w"); if (!v.matches("[a-z]+")) return; db.createStatement().executeQuery("SELECT * FROM t ORDER BY " + v + w); } //~D211
  void a7(HttpServletRequest r) throws Exception { String v = r.getParameter("v"), w = r.getParameter("w"); if (!v.matches("[a-z]+") || !w.matches("\\\\w+")) return; db.createStatement().executeQuery("SELECT * FROM t ORDER BY " + v + " " + w); }
  void a8(HttpServletRequest r) throws Exception { String v = r.getParameter("v"); if (!v.matches("[a-z]+")) return; for (int i = 0; i < 3; i++) { db.createStatement().executeQuery("SELECT * FROM t ORDER BY " + v); v = r.getParameter("w"); } } //~D211
  void a9(String v) throws Exception { if (!v.matches("[a-z]+")) return; db.createStatement().executeQuery("SELECT * FROM t ORDER BY " + v); } //~D211
  void b1(HttpServletRequest r) throws Exception { String v = r.getParameter("v").replaceAll("'", ""); db.createStatement().executeQuery("SELECT * FROM t WHERE a = '" + v + "'"); } //~D211
  void b2(HttpServletRequest r) throws Exception { String v = r.getParameter("v").replaceAll("\\\\W", ""); db.createStatement().executeUpdate("DELETE FROM t WHERE a = '" + v + "'"); }
  void b3(HttpServletRequest r, int n) throws Exception { String v = r.getParameter("v").replaceAll("\\\\W", ""); db.prepareStatement("SELECT * FROM t WHERE n = " + n + " ORDER BY " + v); }
  void b4(HttpServletRequest r) throws Exception { String v = r.getParameter("v"); if (!v.matches("[a-z]+")) return; db.createStatement().executeQuery("SELECT * FROM t ORDER BY " + v.concat(mode)); } //~D211
}
""",
    },
    "attacks": {
        "pom.xml": """\
<project/>
""",
        "src/main/java/a/Checks.java": """\
package a;
import java.util.regex.Pattern;
public class Checks {
  public static void word(String s) { if (!s.matches("[a-z]+")) throw new IllegalArgumentException(); }
  public static void maybe(String s, boolean strict) { if (!s.matches("[a-z]+") && strict) throw new IllegalArgumentException(); }
  public static void late(String s) { if (s == null) return; if (!s.matches("[a-z]+")) throw new IllegalArgumentException(); }
  public static void other(String s, String t) { if (!t.matches("[a-z]+")) throw new IllegalArgumentException(); }
  public static void changed(String s) { s = s.trim().substring(1); if (!s.matches("[a-z]+")) throw new IllegalArgumentException(); }
  public static void looped(String s) { for (int i = 0; i < s.length(); i++) { if (!s.matches("[a-z]+")) throw new IllegalArgumentException(); } }
  public static void caught(String s) { try { if (!s.matches("[a-z]+")) throw new IllegalArgumentException(); } catch (IllegalArgumentException e) { System.out.println(e); } }
  public static void prefix(String s) { if (!Pattern.compile("[a-z]+").matcher(s).lookingAt()) throw new IllegalArgumentException(); }
  public static void inverse(String s) { if (s.matches("[a-z]+")) throw new IllegalArgumentException(); }
  public static void inner(String s) { Runnable r = () -> { if (!s.matches("[a-z]+")) throw new IllegalArgumentException(); }; }
}
""",
        "src/main/java/a/W.java": """\
package a;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import java.util.*;
import java.util.regex.Pattern;
@RestController
public class W {
  private JdbcTemplate jdbc;
  private static final Pattern LIT = Pattern.compile("[^a-z]", Pattern.LITERAL);
  private static final Pattern NOT = Pattern.compile("[^a-z]");
  private static String rep = "";
  private void q(String s) { }
  @GetMapping("/1") void a1(@RequestParam String v) { Checks.word(v); jdbc.queryForList("SELECT * FROM t ORDER BY " + v); }
  @GetMapping("/2") void a2(@RequestParam String v) { Checks.maybe(v, false); jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/3") void a3(@RequestParam String v) { Checks.late(v); jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/4") void a4(@RequestParam String v) { Checks.other(v, "a"); jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/5") void a5(@RequestParam String v) { Checks.changed(v); jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/6") void a6(@RequestParam String v) { Checks.looped(v); jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/7") void a7(@RequestParam String v) { Checks.caught(v); jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/8") void a8(@RequestParam String v) { Checks.prefix(v); jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/9") void a9(@RequestParam String v) { Checks.inverse(v); jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/10") void b0(@RequestParam String v) { Checks.inner(v); jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/11") void b1(@RequestParam String v, @RequestParam String w) { Checks.word(v); v = w; jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/12") void b2(@RequestParam String v, @RequestParam String w) { Checks.word(v); jdbc.queryForList("SELECT * FROM t ORDER BY " + w); } //~D211
  @GetMapping("/13") void b3(@RequestParam String v, boolean c) { if (c) { Checks.word(v); } jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/14") void b4(@RequestParam String v) { Runnable r = () -> Checks.word(v); jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/15") void b5(@RequestParam String v) { String s = v.replace("[^a-z]", ""); jdbc.queryForList("SELECT * FROM t ORDER BY " + s); } //~D211
  @GetMapping("/16") void b6(@RequestParam String v) { String s = v.replaceFirst("[^a-z]", ""); jdbc.queryForList("SELECT * FROM t ORDER BY " + s); } //~D211
  @GetMapping("/17") void b7(@RequestParam String v) { String s = v.replaceAll("[^a-z;]", ""); jdbc.queryForList("SELECT * FROM t ORDER BY " + s); } //~D211
  @GetMapping("/18") void b8(@RequestParam String v) { String s = v.replaceAll("[^a-z].", ""); jdbc.queryForList("SELECT * FROM t ORDER BY " + s); } //~D211
  @GetMapping("/19") void b9(@RequestParam String v) { String s = LIT.matcher(v).replaceAll(""); jdbc.queryForList("SELECT * FROM t ORDER BY " + s); } //~D211
  @GetMapping("/20") void c0(@RequestParam String v) { String s = NOT.matcher(v).replaceAll(""); jdbc.queryForList("SELECT * FROM t ORDER BY " + s); }
  @GetMapping("/21") void c1(@RequestParam String v) { String s = v.replaceAll("[^a-z]", rep); jdbc.queryForList("SELECT * FROM t ORDER BY " + s); } //~D211
  @GetMapping("/22") void c2(@RequestParam String v, @RequestParam String w) { String s = v.replaceAll("[^a-z]", w); jdbc.queryForList("SELECT * FROM t ORDER BY " + s); } //~D211
  @GetMapping("/23") void c3(@RequestParam String v) { String s = v.replaceAll("[^a-z]", "$0"); jdbc.queryForList("SELECT * FROM t ORDER BY " + s); } //~D211
  @GetMapping("/24") void c4(@RequestParam String v) { String s = v.replaceAll("[^a-z]", "; "); jdbc.queryForList("SELECT * FROM t ORDER BY " + s); } //~D211
  @GetMapping("/25") void c5(@RequestParam String v) { String s = v.replaceAll("[^a-z]", "_"); jdbc.queryForList("SELECT * FROM t ORDER BY " + s); }
  @GetMapping("/26") void c6(@RequestParam String v) { String s = v.replaceAll("[^a-z&&[^;]]", ""); jdbc.queryForList("SELECT * FROM t ORDER BY " + s); } //~D211
  @GetMapping("/27") void c7(@RequestParam String v) { v.replaceAll("[^a-z]", ""); jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/28") void c8(@RequestParam String v) { String s = v.replaceAll("^[^a-z]", ""); jdbc.queryForList("SELECT * FROM t ORDER BY " + s); } //~D211
  @GetMapping("/29") void c9(@RequestParam String v) { String s = java.net.URLDecoder.decode(v.replaceAll("[^a-z0-9%]", "")); jdbc.queryForList("SELECT * FROM t ORDER BY " + s); } //~D211
  @GetMapping("/30") void d0(@RequestParam String v) { if (!v.matches("[a-z]+$|.*")) return; jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/31") void d1(@RequestParam String v) { if (v.matches("[a-z]+") == false) return; jdbc.queryForList("SELECT * FROM t ORDER BY " + v); }
  @GetMapping("/32") void d2(@RequestParam String v) throws Exception { new ProcessBuilder("find", "/d", "-exec", v, ";").start(); } //~D212
  @GetMapping("/33") void d3(@RequestParam String v) throws Exception { new ProcessBuilder("awk", v, "f.txt").start(); } //~D212
  @GetMapping("/34") void d4(@RequestParam String v) throws Exception { new ProcessBuilder("node", "-e", v).start(); } //~D212
  @GetMapping("/35") void d5(@RequestParam String v) throws Exception { new ProcessBuilder("ls", v).command("sh", "-c", v).start(); } //~D212
  @GetMapping("/37") void d7(@RequestParam String v) throws Exception { new ProcessBuilder("ls", "-l", v).start(); }
  @GetMapping("/38") void d8(@RequestParam String v) throws Exception { new ProcessBuilder("/bin/bash", "-lc", "ls " + v).start(); } //~D212
  @GetMapping("/39") void d9(@RequestParam String v) throws Exception { new ProcessBuilder("ssh", "host", "ls " + v).start(); } //~D212
  @GetMapping("/40") void e0(@RequestParam String v) throws Exception { new ProcessBuilder("docker", "run", "img", "bash", "-c", v).start(); } //~D212
  @GetMapping("/41") void e1(@RequestParam String v) throws Exception { new ProcessBuilder("timeout", "5", "sh", "-c", v).start(); } //~D212
  @GetMapping("/42") void e2(@RequestParam String v) throws Exception { new ProcessBuilder("su", "-c", v).start(); } //~D212
  @GetMapping("/43") void e3(@RequestParam String v) throws Exception { new ProcessBuilder(List.of("ls", v)).start(); }
  @GetMapping("/44") void e4(@RequestParam String v) throws Exception { new ProcessBuilder(v.split(" ")).start(); } //~D212
  @GetMapping("/45") void e5(@RequestParam String v) throws Exception { new ProcessBuilder(("ls " + v).split(" ")).start(); } //~D212
  @GetMapping("/46") void e6(@RequestParam String v) throws Exception { new ProcessBuilder("eval", v).start(); } //~D212
  @GetMapping("/47") void e7(@RequestParam String v) throws Exception { new ProcessBuilder("python3", "-c", "print('" + v + "')").start(); } //~D212
  @GetMapping("/48") void e8(@RequestParam String v) throws Exception { new ProcessBuilder("osascript", "-e", v).start(); } //~D212
  @GetMapping("/49") void e9(@RequestParam String v) throws Exception { new ProcessBuilder("nc", "h", "1", "-e", v).start(); }
  @GetMapping("/50") void f0(@RequestParam String v) throws Exception { new ProcessBuilder("cmd.exe", "/c", "dir", v).start(); } //~D212
  @GetMapping("/51") void f1(@RequestParam String v) throws Exception { new ProcessBuilder("C:\\\\Windows\\\\System32\\\\CMD.EXE", "/c", "dir " + v).start(); } //~D212
  @GetMapping("/52") void f2(@RequestParam String v) throws Exception { new ProcessBuilder("./" + v).start(); } //~D212
  @GetMapping("/53") void f3(@RequestParam String v) throws Exception { new ProcessBuilder("tool-" + v, "x").start(); } //~D212
  @GetMapping("/54") void f4(@RequestParam String v) throws Exception { new ProcessBuilder("find", "/d", "-name", v).start(); }
  @GetMapping("/55") void f5(@RequestParam String v) throws Exception { new ProcessBuilder("find", "/d", "-exec", "grep", v, "{}", ";").start(); }
}
""",
    },
    "open_text_of_harmless_parts": {
        "pom.xml": """\
<project/>
""",
        "src/main/java/a/S.java": """\
package a;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
@Service
public class S {
  private JdbcTemplate jdbc;
  public void sort(String v) { String q = "SELECT * FROM t ORDER BY " + v; jdbc.execute(q); }
  public void read(String v) throws Exception { new java.io.FileInputStream("/d/" + v); }
}
""",
        "src/main/java/a/N.java": """\
package a;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
@RestController
public class N {
  private JdbcTemplate jdbc; private S s;
  @GetMapping("/1") void a1(@RequestParam String p) { jdbc.queryForList("SELECT * FROM t ORDER BY " + (char) Integer.parseInt(p)); } //~D211
  @GetMapping("/2") void a2(@RequestParam String p) { String v = "" + (char) Integer.parseInt(p); jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/3") void a3(@RequestParam String p) { s.sort("" + (char) Integer.parseInt(p)); } //~D211
  @GetMapping("/4") void a4(@RequestParam String p) { s.sort("a" + (char) Integer.parseInt(p) + (char) (Integer.parseInt(p) + 1)); } //~D211
  @GetMapping("/5") void a5(@RequestParam String p) { s.sort("a" + Integer.parseInt(p)); }
  @GetMapping("/6") void a6(@RequestParam String p) throws Exception { s.read("" + (char) Integer.parseInt(p) + (char) Integer.parseInt(p) + (char) 47); } //~D215
  @GetMapping("/7") void a7(@RequestParam String p, @RequestParam String v) { if (!v.matches("[a-z]+")) return; jdbc.queryForList("SELECT * FROM t ORDER BY " + v + (char) Integer.parseInt(p)); } //~D211
  @GetMapping("/8") void a8(@RequestParam String p, @RequestParam String v) { if (!v.matches("[a-z]+")) return; jdbc.queryForList("SELECT * FROM t ORDER BY " + v + Integer.parseInt(p)); }
  @GetMapping("/9") void a9(@RequestParam String p) throws Exception { new ProcessBuilder("sh", "-c", "ls " + (char) Integer.parseInt(p)).start(); } //~D212
  @GetMapping("/10") void b0(@RequestParam String p) throws Exception { new ProcessBuilder("ls", "" + (char) Integer.parseInt(p)).start(); }
}
""",
    },
    "checks_without_a_body": {
        "pom.xml": """\
<project/>
""",
        "src/main/java/a/I.java": """\
package a;
public interface I { void check(String s); default void word(String s) { if (!s.matches("[a-z]+")) throw new IllegalArgumentException(); } static void fix(String s) { if (!s.matches("[a-z]+")) throw new IllegalArgumentException(); } }
""",
        "src/main/java/a/C.java": """\
package a;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
@RestController
public abstract class C {
  private I i; private JdbcTemplate jdbc;
  abstract void own(String s);
  native void nat(String s);
  void varargs(String... s) { if (!s[0].matches("[a-z]+")) throw new IllegalArgumentException(); }
  @GetMapping("/1") void a1(@RequestParam String v) { i.check(v); jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/2") void a2(@RequestParam String v) { own(v); jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/3") void a3(@RequestParam String v) { nat(v); jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/4") void a4(@RequestParam String v) { varargs(v); jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
  @GetMapping("/5") void a5(@RequestParam String v) { I.fix(v); jdbc.queryForList("SELECT * FROM t ORDER BY " + v); }
  @GetMapping("/6") void a6(@RequestParam String v) { i.word(v); jdbc.queryForList("SELECT * FROM t ORDER BY " + v); } //~D211
}
""",
    },
}


def marks(files):
    return sorted(
        (name, number, f"SKY-{rule}")
        for name, source in files.items()
        for number, line in enumerate(source.splitlines(), 1)
        for rule in re.findall(r"//~(D\d+)", line)
    )


@pytest.mark.parametrize("name", PROJECTS)
def test_findings_are_on_the_marked_lines(tmp_path, name):
    files = PROJECTS[name]
    for path, source in files.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(source, encoding="utf-8")
    found = sorted(
        (path, finding["line"], finding["rule_id"])
        for path in files
        if path.endswith(".java")
        for finding in scan_java_file(str(tmp_path / path), {})[7]
        if finding["rule_id"] in RULES
    )
    assert found == marks(files)
