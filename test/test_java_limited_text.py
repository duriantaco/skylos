"""Text that a check or a conversion limits before it is used.

``//~D211`` marks the line of an expected finding. Every other line is quiet.
"""

import itertools
import re
import string

import pytest

pytest.importorskip("tree_sitter_java")

from skylos.visitors.languages.java import flow, scan_java_file, value_facts
from skylos.visitors.languages.java.regex_text import (
    DIGITS,
    FIXED,
    PLAIN,
    WORDS,
    matched_text,
)

RULES = {"SKY-D211", "SKY-D212", "SKY-D215", "SKY-D216"}

PROJECTS = {
    "regex": {
        "pom.xml": """\
<project/>
""",
        "src/main/java/a/R.java": """\
package a;
import java.util.regex.Pattern;
import java.util.regex.Matcher;
import java.net.URL;
import java.io.*;
import java.sql.*;
import org.springframework.web.bind.annotation.*;
@RestController
public class R {
  private Statement st; private static final Pattern NUM = Pattern.compile("\\\\d+"); private static final Pattern ANY = Pattern.compile(".+"); private static Pattern loose = Pattern.compile("\\\\d+"); private static final Pattern MULTI = Pattern.compile("asc|desc", Pattern.CASE_INSENSITIVE);
  private static final Pattern NAME = Pattern.compile("[a-z_]+");
  @GetMapping("/1") void a1(@RequestParam String x) throws Exception { if (x.matches("\\\\d+")) { st.execute("select " + x); } }
  @GetMapping("/2") void a2(@RequestParam String x) throws Exception { if (!x.matches("[0-9]{1,9}")) { return; } st.execute("select " + x); }
  @GetMapping("/3") void a3(@RequestParam String x) throws Exception { if (x.matches("asc|desc")) { st.execute("select " + x); } }
  @GetMapping("/4") void a4(@RequestParam String x) throws Exception { if (x.matches(".*")) { st.execute("select " + x); } } //~D211
  @GetMapping("/5") void a5(@RequestParam String x) throws Exception { if (!x.matches("\\\\d+")) { st.execute("select " + x); } } //~D211
  @GetMapping("/6") void a6(@RequestParam String x) throws Exception { if (x.matches("\\\\d+")) { System.out.println(x); } st.execute("select " + x); } //~D211
  @GetMapping("/7") void a7(@RequestParam String x, @RequestParam String y) throws Exception { if (y.matches("\\\\d+")) { st.execute("select " + x); } } //~D211
  @GetMapping("/8") void a8(@RequestParam String x) throws Exception { if (NUM.matcher(x).matches()) { st.execute("select " + x); } }
  @GetMapping("/9") void a9(@RequestParam String x) throws Exception { if (NUM.matcher(x).find()) { st.execute("select " + x); } } //~D211
  @GetMapping("/10") void b0(@RequestParam String x) throws Exception { if (ANY.matcher(x).matches()) { st.execute("select " + x); } } //~D211
  @GetMapping("/11") void b1(@RequestParam String x) throws Exception { if (Pattern.matches("\\\\d+", x)) { st.execute("select " + x); } }
  @GetMapping("/12") void b2(@RequestParam String x) throws Exception { if (Pattern.matches(x, "\\\\d+")) { st.execute("select " + x); } } //~D211
  @GetMapping("/13") void b3(@RequestParam String x) throws Exception { if (MULTI.matcher(x).matches()) { st.execute("select " + x); } } //~D211
  @GetMapping("/14") void b4(@RequestParam String x) throws Exception { if (x.matches("\\\\d+")) { x = x + "'"; st.execute("select " + x); } }
  @GetMapping("/15") void b5(@RequestParam String x, @RequestParam String y) throws Exception { if (x.matches("\\\\d+")) { x = y; st.execute("select " + x); } } //~D211
  @GetMapping("/16") void b6(@RequestParam String x) throws Exception { if (x.matches("\\\\d+") || x.length() < 3) { st.execute("select " + x); } } //~D211
  @GetMapping("/17") void b7(@RequestParam String x) throws Exception { if (x.trim().matches("\\\\d+")) { st.execute("select " + x); } } //~D211
  @GetMapping("/18") void b8(@RequestParam String x) throws Exception { if (x.matches("http://api\\\\.example\\\\.com")) { new URL(x).openStream(); } }
  @GetMapping("/19") void b9(@RequestParam String x) throws Exception { if (x.matches("http://api\\\\.example\\\\.com.*")) { new URL(x).openStream(); } } //~D216
  @GetMapping("/20") void c0(@RequestParam String x) throws Exception { if (x.matches("\\\\d+")) { new URL("http://" + x + "/").openStream(); } } //~D216
  @GetMapping("/21") void c1(@RequestParam String x) throws Exception { if (x.matches("[a-z]+")) { new URL("http://" + x + "/").openStream(); } } //~D216
  @GetMapping("/22") void c2(@RequestParam String x) throws Exception { if (x.matches("[a-z]+")) { new FileInputStream("/d/" + x); } }
  @GetMapping("/23") void c3(@RequestParam String x) throws Exception { if (x.matches("[a-z/.]+")) { new FileInputStream("/d/" + x); } } //~D215
  @GetMapping("/24") void c4(@RequestParam String x) throws Exception { if (x.matches("[a-z]+")) { st.execute("select * from " + x); } }
  @GetMapping("/25") void c5(@RequestParam String x) throws Exception { if (NAME.matcher(x).matches()) { run(x); } }
  @GetMapping("/26") void c6(@RequestParam String x) throws Exception { run2(x); }
  @GetMapping("/27") void c7(@RequestParam String x) throws Exception { run3(x); }
  @GetMapping("/28") void c8(@RequestParam String x) throws Exception { run4(x); }
  @GetMapping("/29") void c9(@RequestParam String x) throws Exception { if (loose.matcher(x).matches()) { st.execute("select " + x); } }
  @GetMapping("/30") void d0(@RequestParam String x) throws Exception { String y = x.matches("\\\\d+") ? x : "0"; st.execute("select " + y); }
  @GetMapping("/31") void d1(@RequestParam String x) throws Exception { if (NAME.matcher(x).matches()) { run5(java.net.URLDecoder.decode(x, "UTF-8")); } }
  void run(String q) throws Exception { st.execute(q); }
  void run2(String q) throws Exception { if (!q.matches("\\\\w+")) { throw new IOException(); } String t = "select '" + q + "'"; st.execute(t); }
  void run3(String q) throws Exception { String s = q.replace("'", "''"); String t = "select '" + s + "'"; st.execute(t); } //~D211
  void run4(String q) throws Exception { String s = q.replace("\\"", "''"); String t = "select '" + s + "'"; st.execute(t); } //~D211
  void run5(String q) throws Exception { st.execute(q); } //~D211
}
""",
    },
    "paths": {
        "pom.xml": """\
<project/>
""",
        "src/main/java/a/P.java": """\
package a;
import java.io.*;
import java.nio.file.*;
import org.apache.commons.io.FilenameUtils;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.*;
@RestController
public class P {
  @GetMapping("/1") void a1(@RequestParam String x) throws Exception { new FileInputStream("/d/" + FilenameUtils.getName(x)); }
  @GetMapping("/2") void a2(@RequestParam String x) throws Exception { String n = new File(x).getName(); new FileInputStream(new File("/d", n)); }
  @GetMapping("/3") void a3(@RequestParam String x) throws Exception { Path p = Paths.get(x).getFileName(); Files.readAllBytes(Paths.get("/d").resolve(p)); }
  @GetMapping("/4") void a4(@RequestParam String x) throws Exception { new FileInputStream("/d/" + FilenameUtils.getPath(x)); } //~D215
  @GetMapping("/5") void a5(@RequestParam String x) throws Exception { String n = FilenameUtils.getName(x); new FileInputStream("/d/" + n + x); } //~D215
  @GetMapping("/6") void a6(@RequestParam String x) throws Exception { String n = FilenameUtils.getName(x); n = x; new FileInputStream("/d/" + n); } //~D215
  @GetMapping("/7") void a7(@RequestParam String x) throws Exception { String n = FilenameUtils.getName(x); n += x; new FileInputStream("/d/" + n); } //~D215
  @GetMapping("/8") void a8(@RequestParam String x) throws Exception { String n = FilenameUtils.getName(x); new FileInputStream("/d/" + java.net.URLDecoder.decode(n, "UTF-8")); } //~D215
  @GetMapping("/9") void a9(@RequestParam String x) throws Exception { String n = x; if (x.length() > 3) { n = FilenameUtils.getName(x); } new FileInputStream("/d/" + n); } //~D215
  @GetMapping("/10") void b0(@RequestParam String x) throws Exception { new FileInputStream("/d/" + StringUtils.getFilename(x)); }
  @GetMapping("/11") void b1(@RequestParam String x) throws Exception { new FileInputStream("/d/" + other.getName(x)); } //~D215
  @GetMapping("/12") void b2(@RequestParam String x) throws Exception { new FileInputStream("/d/" + base(x)); }
  @GetMapping("/13") void b3(@RequestParam String x) throws Exception { new FileInputStream("/d/" + both(x)); } //~D215
  @GetMapping("/14") void b4(@RequestParam String x) throws Exception { new FileInputStream(x.replace("'", "")); } //~D215
  @GetMapping("/15") void b5(@RequestParam String x) throws Exception { new FileInputStream("/d/" + wrapped(x)); }
  Other other;
  static String wrapped(String x) { return base(x); }
  static String base(String x) { return FilenameUtils.getBaseName(x) + ".txt"; }
  static String both(String x) { if (x.length() > 3) { return x; } return FilenameUtils.getBaseName(x); }
}
""",
        "src/main/java/a/Own.java": """\
package a;
import java.io.*;
import org.springframework.web.bind.annotation.*;
@RestController
public class Own {
  static class FilenameUtils { static String getName(String x) { return x; } }
  @GetMapping("/1") void a1(@RequestParam String x) throws Exception { new FileInputStream("/d/" + FilenameUtils.getName(x)); } //~D215
}
""",
    },
    "forms": {
        "pom.xml": """\
<project/>
""",
        "src/main/java/a/F.java": """\
package a;
import javax.validation.Valid;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.*;
@RestController
public class F {
  private Repo repo;
  @PostMapping("/1") void a1(@Valid Form form, BindingResult r) { if (r.hasErrors()) { return; } repo.create(form.getUsername()); }
  @PostMapping("/2") void a2(Form form) { repo.create(form.getUsername()); } //~D211
  @PostMapping("/3") void a3(@Valid Form form, BindingResult r) { repo.create(form.getUsername()); } //~D211
  @PostMapping("/4") void a4(@Valid @RequestBody Form form) { repo.create(form.getUsername()); }
  @PostMapping("/5") void a5(@Valid @RequestBody Form form) { repo.create(form.getNote()); } //~D211
  @PostMapping("/6") void a6(@Valid @RequestBody Form form) { repo.create(form.getFree()); } //~D211
  @PostMapping("/7") void a7(@Me User user) { repo.create(user.getName()); }
  @PostMapping("/8") void a8(@Mine User user) { repo.create(user.getName()); } //~D211
}
""",
        "src/main/java/a/Form.java": """\
package a;
import javax.validation.constraints.*;
public class Form { @NotNull @Pattern(regexp = "[a-z0-9-]*", message = "x") private String username; private String note; @Pattern(regexp = ".*") private String free;
  public String getUsername() { return username; } public String getNote() { return note; } public String getFree() { return free; } }
""",
        "src/main/java/a/Me.java": """\
package a;
@org.springframework.security.core.annotation.AuthenticationPrincipal
public @interface Me { }
""",
        "src/main/java/a/Mine.java": """\
package a;
public @interface Mine { }
""",
        "src/main/java/a/User.java": """\
package a;
public class User { private String name; public String getName() { return name; } }
""",
        "src/main/java/a/Repo.java": """\
package a;
import org.springframework.jdbc.core.JdbcTemplate;
public class Repo { private JdbcTemplate jdbc; public void create(String n) { String q = n; jdbc.execute(q); } }
""",
    },
    "quotes": {
        "pom.xml": """\
<project/>
""",
        "src/main/java/a/Q.java": """\
package a;
import java.sql.*;
import org.springframework.web.bind.annotation.*;
@RestController
public class Q {
  private Statement st;
  @GetMapping("/1") void a1(@RequestParam String x) throws Exception { doubled(x); }
  @GetMapping("/2") void a2(@RequestParam String x) throws Exception { unquoted(x); }
  @GetMapping("/3") void a3(@RequestParam String x) throws Exception { removed(x); }
  @GetMapping("/4") void a4(@RequestParam String x, @RequestParam String y) throws Exception { two(x, y); }
  @GetMapping("/5") void a5(@RequestParam String x) throws Exception { after(x); }
  @GetMapping("/6") void a6(@RequestParam String x) throws Exception { again(x); }
  @GetMapping("/7") void a7(@RequestParam String x) throws Exception { viaHelper(x); }
  @GetMapping("/8") void a8(@RequestParam String x) throws Exception { chars(x); }
  @GetMapping("/9") void a9(@RequestParam String x) throws Exception { group(x); }
  void doubled(String q) throws Exception { String s = q.replace("'", "''"); String t = "select '" + s + "'"; st.execute(t); } //~D211
  void unquoted(String q) throws Exception { String s = q.replace("'", ""); String t = "select a from b where id=" + s; st.execute(t); } //~D211
  void removed(String q) throws Exception { String s = q.replace("'", ""); String t = "select '" + s + "'"; st.execute(t); }
  void two(String q, String p) throws Exception { q = q.replace("'", ""); p = p.replace("'", ""); String t = "select a where n='" + q + "' and p='" + p + "'"; st.execute(t); } //~D211
  void after(String q) throws Exception { String s = q.replace("'", ""); String t = "select a where n='x' and id=" + s + " and p='y'"; st.execute(t); } //~D211
  void again(String q) throws Exception { String s = q.replace("'", ""); String t = "select '" + s + "'"; t += q; st.execute(t); } //~D211
  void viaHelper(String q) throws Exception { String t = "insert into l values ('" + System.currentTimeMillis() + "', '" + clean(q) + "')"; st.execute(t); }
  void chars(String q) throws Exception { q = q.replace('\\'', '"'); String t = "select '" + q + "' limit 1"; st.execute(t); }
  void group(String q) throws Exception { String s = q.replaceAll("'", "$0"); String t = "select '" + s + "'"; st.execute(t); } //~D211
  static String clean(String q) { return q.replace("'", ""); }
}
""",
    },
    "commands": {
        "pom.xml": """\
<project/>
""",
        "src/main/java/a/C.java": """\
package a;
import org.springframework.web.bind.annotation.*;
@RestController
public class C {
  @GetMapping("/1") void a1(@RequestParam String x) throws Exception { if (x.matches("[a-z]+")) { run(x); } }
  @GetMapping("/2") void a2(@RequestParam String x) throws Exception { if (x.matches("start|stop")) { run2(x); } }
  void run(String c) throws Exception { new ProcessBuilder("sh", "-c", c).start(); } //~D212
  void run2(String c) throws Exception { new ProcessBuilder("sh", "-c", c).start(); }
}
""",
    },
    "names": {
        "pom.xml": """\
<project/>
""",
        "src/main/java/a/N.java": """\
package a;
import java.io.*;
import org.apache.commons.io.FilenameUtils;
import org.springframework.web.bind.annotation.*;
@RestController
public class N {
  @GetMapping("/1") void a1(@RequestParam String x, @RequestParam String y) throws Exception { new FileInputStream("/d/" + FilenameUtils.getName(x) + "/" + FilenameUtils.getName(y)); } //~D215
  @GetMapping("/2") void a2(@RequestParam String x, @RequestParam String y) throws Exception { String a = FilenameUtils.getName(x); String b = FilenameUtils.getName(y); new FileInputStream(new File(new File("/d", a), b)); } //~D215
  @GetMapping("/3") void a3(@RequestParam String x, @RequestParam String y) throws Exception { File a = new File("/d", FilenameUtils.getName(x)); new FileInputStream(new File(a, FilenameUtils.getName(y))); } //~D215
  @GetMapping("/4") void a4(@RequestParam String x) throws Exception { new FileInputStream("/d/" + FilenameUtils.getBaseName(x) + "." + FilenameUtils.getExtension(x)); }
  @GetMapping("/5") void a5(@RequestParam String x) throws Exception { String e = FilenameUtils.getExtension(x); String b = FilenameUtils.getBaseName(x); new FileInputStream(String.format("/d/%s.%s", b, e)); }
  @GetMapping("/6") void a6(@RequestParam String x, @RequestParam String y) throws Exception { if (x.matches("[a-z]+")) { new FileInputStream("/d/" + x + "/" + FilenameUtils.getName(y)); } }
  @GetMapping("/7") void a7(@RequestParam String x, @RequestParam String y) throws Exception { new FileInputStream("/d/" + one(x) + "/" + one(y)); } //~D215
  @GetMapping("/8") void a8(@RequestParam String x, @RequestParam String y) throws Exception { new FileInputStream("/d/" + both(x, y)); } //~D215
  static String one(String x) { return FilenameUtils.getName(x); }
  static String both(String x, String y) { return FilenameUtils.getName(x) + "/" + FilenameUtils.getName(y); }
}
""",
    },
    "form_checks": {
        "pom.xml": """\
<project/>
""",
        "src/main/java/a/F.java": """\
package a;
import javax.validation.Valid;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.*;
@RestController
public class F {
  private Repo repo;
  @PostMapping("/1") void a1(@Valid Form form, BindingResult r) { if (r.hasErrors()) { System.out.println("bad"); } repo.create(form.getUsername()); } //~D211
  @PostMapping("/2") void a2(@Valid Form form, BindingResult r) { repo.create(form.getUsername()); if (r.hasErrors()) { return; } } //~D211
  @PostMapping("/3") void a3(@Valid Form form, BindingResult r) { if (on) { if (r.hasErrors()) { return; } } repo.create(form.getUsername()); } //~D211
  @PostMapping("/4") void a4(@Valid Form form, BindingResult r) { if (!r.hasErrors()) { return; } repo.create(form.getUsername()); } //~D211
  @PostMapping("/5") void a5(@Valid Form form, BindingResult r) { if (on || r.hasErrors()) { return; } repo.create(form.getUsername()); }
  @PostMapping("/6") void a6(@Valid Form form, BindingResult r) { if (on && r.hasErrors()) { return; } repo.create(form.getUsername()); } //~D211
  @PostMapping("/7") void a7(@Valid @RequestBody Form form) { repo.create(form.getAlias()); } //~D211
  @PostMapping("/8") void a8(@Valid @RequestBody Form form) { form.setUsername(form.getNote()); repo.create(form.getUsername()); } //~D211
  @PostMapping("/9") void a9(@Valid Form form, BindingResult r) { if (r.hasErrors()) { throw new IllegalStateException(); } repo.create(form.getUsername()); }
  @PostMapping("/10") void b0(@Valid Form form, BindingResult r) { if (!r.hasErrors()) { repo.create(form.getUsername()); } }
  @PostMapping("/11") void b1(@Valid @RequestBody Form form, @RequestBody Form other) { form = other; repo.create(form.getUsername()); } //~D211
  @PostMapping("/12") void b2(@Valid @RequestBody Form form) { repo.create(form.getUsername()); }
}
""",
        "src/main/java/a/Form.java": """\
package a;
import javax.validation.constraints.*;
public class Form { @Pattern(regexp = "[a-z0-9-]*", message = "x") private String username; @Pattern(regexp = "[a-z]*") private String alias; private String note;
  public String getUsername() { return username; } public String getNote() { return note; } public String getAlias() { return note; } public void setUsername(String u) { username = u; } }
""",
        "src/main/java/a/Repo.java": """\
package a;
import org.springframework.jdbc.core.JdbcTemplate;
public class Repo { private JdbcTemplate jdbc; public void create(String n) { String q = n; jdbc.execute(q); } }
""",
    },
    "assigned_locals": {
        "pom.xml": """\
<project/>
""",
        "src/main/java/a/L.java": """\
package a;
import java.util.*;
import javax.servlet.http.*;
import java.io.*;
public class L extends HttpServlet {
  void other(List<String> ok, String x) { ok = new ArrayList<>(); ok.add(x); this.name = x; }
  private String name;
  protected void doGet(HttpServletRequest r, HttpServletResponse res) throws IOException { String x = r.getParameter("v"); List<String> ok = List.of("a", "b"); if (ok.contains(x)) { new FileInputStream(x); } }
  protected void doPost(HttpServletRequest r, HttpServletResponse res) throws IOException { String x = r.getParameter("v"); List<String> ok = List.of("a", "b"); ok = new ArrayList<>(ok); ok.add(x); if (ok.contains(x)) { new FileInputStream(x); } } //~D215
  protected void doPut(HttpServletRequest r, HttpServletResponse res) throws IOException { String x = r.getParameter("v"); List<String> ok = List.of("a", "b"); if (x.length() > 2) { ok = List.of(x); } if (ok.contains(x)) { new FileInputStream(x); } } //~D215
  protected void doHead(HttpServletRequest r, HttpServletResponse res) throws IOException { String x = r.getParameter("v"); List<String> ok = List.of("a", "b"); for (int i = 0; i < 2; i++) { if (ok.contains(x)) { new FileInputStream(x); } ok = List.of(x); } } //~D215
}
""",
    },
    "composed": {
        "pom.xml": """\
<project/>
""",
        "src/main/java/a/Z.java": """\
package a;
import java.io.*;
import java.nio.file.*;
import java.sql.*;
import org.apache.commons.io.FilenameUtils;
import org.springframework.web.bind.annotation.*;
@RestController
public class Z {
  private Statement st; private String root;
  @GetMapping("/1") void a1(@RequestParam String x) throws Exception { new FileInputStream(in(root, FilenameUtils.getName(x))); }
  @GetMapping("/2") void a2(@RequestParam String x) throws Exception { new FileInputStream(in(root, x)); } //~D215
  @GetMapping("/3") void a3(@RequestParam String x) throws Exception { new FileInputStream(in(x, FilenameUtils.getName(x))); } //~D215
  @GetMapping("/4") void a4(@RequestParam String x) throws Exception { new FileInputStream(twice(root, FilenameUtils.getName(x))); } //~D215
  @GetMapping("/5") void a5(@RequestParam String x) throws Exception { new FileInputStream(decoded(root, FilenameUtils.getName(x))); } //~D215
  @GetMapping("/6") void a6(@RequestParam String x) throws Exception { new FileInputStream(changed(root, FilenameUtils.getName(x))); } //~D215
  @GetMapping("/7") void a7(@RequestParam String x) throws Exception { Files.readAllBytes(Paths.get(file(root, FilenameUtils.getName(x)).getAbsolutePath())); }
  @GetMapping("/8") void a8(@RequestParam String x) throws Exception { new FileInputStream(again(root, FilenameUtils.getName(x))); } //~D215
  @GetMapping("/9") void a9(@RequestParam String x) throws Exception { new FileInputStream(in(in(root, FilenameUtils.getName(x)), FilenameUtils.getName(x))); } //~D215
  @GetMapping("/10") void b0(@RequestParam String x) throws Exception { new FileInputStream(in(root, in("a", FilenameUtils.getName(x)))); }
  static String in(String dir, String name) { return dir + "/" + name; }
  static String twice(String dir, String name) { return dir + "/" + name + "/" + name + "/x"; }
  static String again(String dir, String name) { String p = dir + "/" + name; return p + "/" + name; }
  static String decoded(String dir, String name) throws Exception { return dir + "/" + java.net.URLDecoder.decode(name, "UTF-8"); }
  static String changed(String dir, String name) throws Exception { name = java.net.URLDecoder.decode(name, "UTF-8"); return dir + "/" + name; }
  static File file(String dir, String name) { File f = new File(dir + File.separator + name); if (!f.exists()) { f.getParentFile().mkdirs(); } return f; }
  @GetMapping("/11") void b1(@RequestParam String x) throws Exception { q1(x); }
  @GetMapping("/12") void b2(@RequestParam String x) throws Exception { q2(x); }
  @GetMapping("/13") void b3(@RequestParam String x) throws Exception { q3(x); }
  @GetMapping("/14") void b4(@RequestParam String x) throws Exception { q4(x); }
  void q1(String q) throws Exception { String s = "' and id=" + q.replace("'", ""); String t = "select a where n='" + s; st.execute(t); } //~D211
  void q2(String q) throws Exception { String t = "select a where n='" + String.format("' and id=%s", q.replace("'", "")); st.execute(t); } //~D211
  void q3(String q) throws Exception { String tail = "' and id="; String t = "select a where n='" + tail + q.replace("'", ""); st.execute(t); } //~D211
  void q4(String q) throws Exception { String head = "select a where n='"; String t = head + q.replace("'", "") + "'"; st.execute(t); }
}
""",
    },
    "accessors": {
        "pom.xml": """\
<project/>
""",
        "src/main/java/a/Other.java": """\
package a;
public record Other(String name, int age, Integer size, java.util.List<Integer> ids, long total) {}
""",
        "src/main/java/a/Bean.java": """\
package a;
public class Bean { private String name; private int age; private Long size;
  public String getName() { return name; } public int getAge() { return age; } public Long getSize() { return size; } public boolean isOn() { return true; } }
""",
        "src/main/java/a/Lom.java": """\
package a;
import lombok.Data;
@Data public class Lom { private String name; private int age; private Long size; }
""",
        "src/main/java/a/Base.java": """\
package a;
public class Base { public String getAge() { return "x"; } public String getSize() { return "x"; } }
""",
        "src/main/java/a/Inherits.java": """\
package a;
public class Inherits extends Base { private int age; private int size; }
""",
        "src/main/java/a/Off.java": """\
package a;
import lombok.*;
@Data public class Off extends Base { @Getter(AccessLevel.NONE) private int age; @Getter private int size; }
""",
        "src/main/java/a/Gen.java": """\
package a;
public class Gen<Integer> { public Integer getAge() { return null; } public long getSize() { return 1; } }
""",
        "src/main/java/a/Mix.java": """\
package a;
public class Mix { public char getC() { return 'a'; } public Object getO() { return null; } public int getN(String s) { return 1; } public String getN() { return ""; } public int[] getA() { return null; } public Number getB() { return null; } }
""",
        "src/main/java/b/Long.java": """\
package b;
public class Long { public String toString() { return "x"; } }
""",
        "src/main/java/b/Own.java": """\
package b;
public class Own { public Long getSize() { return null; } public Integer getAge() { return null; } }
""",
        "src/main/java/b/Imp.java": """\
package b;
import c.Integer;
public class Imp { public Integer getAge() { return null; } }
""",
        "src/main/java/a/Z.java": """\
package a;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import b.*;
@RestController
public class Z {
  record Form(String name, int age, Integer size) {}
  record Odd(String name, int age) { public Odd { } public String text() { return name; } }
  static class In { private int age; private String name; public int getAge() { return age; } public String getName() { return name; } }
  JdbcClient jc; JdbcTemplate jt;
  @PostMapping("/1") void a1(@RequestBody Form f) { jc.sql("select " + f.age()).query(); }
  @PostMapping("/2") void a2(@RequestBody Form f) { jc.sql("select " + f.size()).query(); }
  @PostMapping("/3") void a3(@RequestBody Form f) { jc.sql("select " + f.name()).query(); } //~D211
  @PostMapping("/4") void a4(@RequestBody Other f) { jt.queryForList("select " + f.age()); }
  @PostMapping("/5") void a5(@RequestBody Other f) { jt.queryForList("select " + f.name()); } //~D211
  @PostMapping("/6") void a6(@RequestBody Other f) { jt.queryForList("select " + f.size()); }
  @PostMapping("/7") void a7(@RequestBody Bean f) { jt.queryForList("select " + f.getAge()); }
  @PostMapping("/8") void a8(@RequestBody Bean f) { jt.queryForList("select " + f.getSize()); }
  @PostMapping("/9") void a9(@RequestBody Bean f) { jt.queryForList("select " + f.getName()); } //~D211
  @PostMapping("/10") void b1(@RequestBody In f) { jt.queryForList("select " + f.getAge()); }
  @PostMapping("/11") void b2(@RequestBody In f) { jt.queryForList("select " + f.getName()); } //~D211
  @PostMapping("/12") void b3(@RequestBody Lom f) { jt.queryForList("select " + f.getAge()); }
  @PostMapping("/13") void b4(@RequestBody Lom f) { jt.queryForList("select " + f.getName()); } //~D211
  @PostMapping("/14") void b5(@RequestBody Odd f) { jt.queryForList("select " + f.text()); } //~D211
  @PostMapping("/15") void b6(@RequestBody Form f) { int n = f.age(); jt.queryForList("select " + n); }
  @PostMapping("/16") void b7(@RequestBody Form f) { var n = f.age(); jt.queryForList("select " + n); }
  @PostMapping("/17") void b8(@RequestBody Missing f) { jt.queryForList("select " + f.getAge()); } //~D211
  @PostMapping("/18") void b9(@RequestBody Inherits f) { jt.queryForList("select " + f.getAge()); } //~D211
  @PostMapping("/19") void c1(@RequestBody Off f) { jt.queryForList("select " + f.getAge()); } //~D211
  @PostMapping("/20") void c2(@RequestBody Off f) { jt.queryForList("select " + f.getSize()); }
  @PostMapping("/21") void c3(@RequestBody Gen<String> f) { jt.queryForList("select " + f.getAge()); } //~D211
  @PostMapping("/22") void c4(@RequestBody Gen<String> f) { jt.queryForList("select " + f.getSize()); }
  @PostMapping("/23") void c5(@RequestBody Mix f) { jt.queryForList("select " + f.getC()); } //~D211
  @PostMapping("/24") void c6(@RequestBody Mix f) { jt.queryForList("select " + f.getO()); } //~D211
  @PostMapping("/25") void c7(@RequestBody Mix f) { jt.queryForList("select " + f.getN()); } //~D211
  @PostMapping("/26") void c8(@RequestBody Mix f) { jt.queryForList("select " + f.getB()); } //~D211
  @PostMapping("/27") void c9(@RequestBody b.Own f) { jt.queryForList("select " + f.getSize()); } //~D211
  @PostMapping("/28") void d1(@RequestBody b.Own f) { jt.queryForList("select " + f.getAge()); }
  @PostMapping("/29") void d2(@RequestBody b.Imp f) { jt.queryForList("select " + f.getAge()); } //~D211
  @PostMapping("/30") void d3(@RequestBody Bean f) throws Exception { new java.net.URL("http://" + f.getAge()).openStream(); } //~D216
  @PostMapping("/31") void d4(@RequestBody Bean f) throws Exception { new java.net.URL("http://a.example/" + f.getAge()).openStream(); }
  @PostMapping("/32") void d5(@RequestBody Bean f) { f = other(); jt.queryForList("select " + f.getAge()); }
  @PostMapping("/33") void d6(@RequestBody Bean f) { helper(f); }
  void helper(Bean g) { jt.queryForList("select " + g.getAge()); }
  @PostMapping("/34") void d7(@RequestBody Bean f) { helper2(f); }
  void helper2(Bean g) { jt.queryForList("select " + g.getName()); } //~D211
  static Bean other() { return null; }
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


@pytest.mark.parametrize(
    "expression, kind",
    [
        (r"http://example\\.com", FIXED),
        ("^(?:asc|desc)$", FIXED),
        (r"\\d+", DIGITS),
        ("[0-9]{1,5}", DIGITS),
        (r"[\\w-]+", WORDS),
        ("[a-zA-Z_][a-zA-Z0-9_]*", PLAIN),
        (".*", None),
        ("[^/]+", None),
        ("a|.*", None),
        ("[a-z&&[^b]]+", None),
        ("(?i)abc", None),
        ("(?=a)b", None),
        ("[+-9]+", None),
        ("[A-z]+", None),
        (r"\\Q.*\\E", None),
        (r"\\S+", None),
        ("(a", None),
        ("", None),
    ],
)
def test_kind_of_text_that_an_expression_matches(expression, kind):
    assert matched_text(expression) == kind


def test_an_expression_never_matches_more_than_its_kind_allows():
    parts = ["a", "/", ".", r"\\.", r"\\d", r"\\w", "[^a]", "[a-c-]", "[+-9]", "|"]
    parts += ["(", ")", "*", "+", "{2}", "-", "[a-]", "^", "$"]
    texts = [
        "".join(text)
        for n in range(4)
        for text in itertools.product("a0/.-;", repeat=n)
    ]
    allowed = {
        DIGITS: string.digits,
        WORDS: string.ascii_letters + string.digits + "_-",
    }
    checked = 0
    for size in range(1, 4):
        for expression in map("".join, itertools.product(parts, repeat=size)):
            kind = matched_text(expression)
            if kind not in allowed:
                continue
            pattern = re.compile(expression.replace("\\\\", "\\"), re.ASCII)
            matched = "".join(text for text in texts if pattern.fullmatch(text))
            assert set(matched) <= set(allowed[kind]), expression
            checked += 1
    assert checked > 100


def test_every_mark_is_part_of_the_state():
    state = flow.JavaFlowState()
    for number, mark in enumerate(value_facts.MARKS):
        getattr(state, mark).add(f"x{number}")
    copied = state.copy()
    for number, mark in enumerate(value_facts.MARKS):
        assert getattr(copied, mark) == {f"x{number}"}
        assert getattr(copied, mark) is not getattr(state, mark)


def test_a_helper_that_changes_is_read_again(tmp_path):
    helper = tmp_path / "Names.java"
    caller = tmp_path / "View.java"
    caller.write_text(
        """\
import java.sql.*;
import javax.servlet.http.*;

class View {
    void show(HttpServletRequest r, Statement st) throws Exception {
        String name = Names.read(r);
        st.execute("SELECT * FROM t ORDER BY " + name);
    }
}
""",
        encoding="utf-8",
    )
    severities = []
    for result in ('r.getParameter("n")', '"id"', 'r.getParameter("n")'):
        helper.write_text(
            "import javax.servlet.http.*;\n\nfinal class Names {\n"
            f"    static String read(HttpServletRequest r) {{ return {result}; }}\n}}\n",
            encoding="utf-8",
        )
        findings = scan_java_file(str(caller), {})[7]
        severities.append([finding["severity"] for finding in findings])
    assert severities == [["CRITICAL"], ["HIGH"], ["CRITICAL"]]
