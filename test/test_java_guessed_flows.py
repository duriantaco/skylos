"""Request data that is only suspected is not followed into other methods.

``//~D211`` marks the line of an expected finding. Every other line is quiet.
"""

import re

import pytest

pytest.importorskip("tree_sitter_java")

from skylos.visitors.languages.java import scan_java_file

RULES = {"SKY-D211", "SKY-D212", "SKY-D215", "SKY-D216"}


PROJECTS = {
    "guesses": {
        "pom.xml": """\
<project/>
""",
        "src/main/java/a/Texts.java": """\
package a;
public final class Texts {
  public static String format(String t, Object... p) { return new Formatter(t).run(p); }
  public static String wrap(String t) { return "'" + t + "'"; }
  public static String count(String t) { return "" + t.length(); }
}
""",
        "src/main/java/a/Formatter.java": """\
package a;
public class Formatter { Formatter(String t) { } String run(Object[] p) { return ""; } }
""",
        "src/main/java/a/User.java": """\
package a;
public class User {
  private String name; private String password;
  public User(String name, String password) { this.name = name; this.password = password; }
  public String getName() { return name; }
  public String getPassword() { return password; }
}
""",
        "src/main/java/a/Filter.java": """\
package a;
public class Filter { private final String text; public Filter(String text) { this.text = text; } public String getText() { return text; } }
""",
        "src/main/java/a/Users.java": """\
package a;
public interface Users { User save(User u); String find(String n); }
""",
        "src/main/java/a/Store.java": """\
package a;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
@Service
public class Store {
  private JdbcTemplate jdbc; private Users users;
  public void add(String name, String password) { User u = users.save(new User(name, password)); String q = "CREATE SCHEMA " + u.getName(); jdbc.execute(q); }
  public void addPlain(String name, String password) { User u = new User(name, password); String q = "CREATE SCHEMA " + u.getName(); jdbc.execute(q); }
  public void drop(User u) { String q = "DROP SCHEMA " + u.getName(); jdbc.execute(q); }
  public void filtered(Filter f) { String q = "SELECT * FROM t ORDER BY " + f.getText(); jdbc.execute(q); }
  public void formatted(String n) { String q = Texts.format("SELECT * FROM t ORDER BY {}", n); jdbc.execute(q); }
  public void wrapped(String n) { String q = "SELECT * FROM t WHERE n = " + Texts.wrap(n); jdbc.execute(q); }
  public void counted(String n) { String q = "SELECT * FROM t WHERE n = " + Texts.count(n); jdbc.execute(q); }
  public void looked(String n) { String q = "SELECT * FROM t WHERE n = " + users.find(n); jdbc.execute(q); }
  public void library(String n) { String q = "SELECT * FROM t WHERE n = " + org.apache.commons.lang3.StringUtils.abbreviate(n, 9); jdbc.execute(q); }
  public void sorted(String n) { String q = "SELECT * FROM t ORDER BY " + n; jdbc.execute(q); }
}
""",
        "src/main/java/a/Web.java": """\
package a;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
@RestController
public class Web {
  private Store store; private JdbcTemplate jdbc;
  @PostMapping("/1") void a1(@RequestParam String n, @RequestParam String p) { if (!n.matches("[a-z]+")) return; store.add(n, p); }
  @PostMapping("/2") void a2(@RequestParam String n, @RequestParam String p) { if (!n.matches("[a-z]+")) return; store.addPlain(n, p); }
  @PostMapping("/3") void a3(@RequestParam String n, @RequestParam String p) { if (!n.matches("[a-z]+")) return; store.drop(new User(n, p)); }
  @PostMapping("/4") void a4(@RequestParam String n) { store.drop(new User(n, "x")); }
  @PostMapping("/5") void a5(@RequestParam String n, @RequestParam String p) { store.drop(new User(n, p)); } //~D211
  @PostMapping("/6") void a6(@RequestParam String n) { store.filtered(new Filter(n)); } //~D211
  @PostMapping("/7") void a7(@RequestBody User u) { store.drop(u); } //~D211
  @PostMapping("/8") void a8(@RequestParam String n) { store.formatted(n); }
  @PostMapping("/9") void a9(@RequestParam String n) { store.wrapped(n); } //~D211
  @PostMapping("/10") void b0(@RequestParam String n) { store.counted(n); }
  @PostMapping("/11") void b1(@RequestParam String n) { store.looked(n); }
  @PostMapping("/12") void b2(@RequestParam String n) { store.library(n); } //~D211
  @PostMapping("/13") void b3(@RequestParam String n) { store.sorted(Texts.format("{}", n)); }
  @PostMapping("/14") void b4(@RequestParam String n) { store.sorted(Texts.wrap(n)); } //~D211
  @PostMapping("/15") void b5(@RequestParam String n) { store.sorted(n.trim() + Texts.format("{}", n)); } //~D211
  @PostMapping("/16") void b6(@RequestParam String n) { String t = Texts.format("{}", n); store.sorted(t.trim()); }
  @PostMapping("/17") void b7(@RequestParam String n) { jdbc.execute(Texts.format("SELECT * FROM t ORDER BY {}", n)); } //~D211
  @PostMapping("/18") void b8(@RequestParam String n, @RequestParam String p) { jdbc.execute("SELECT * FROM t ORDER BY " + new User(n, "x").getName()); } //~D211
  @PostMapping("/19") void b9(@RequestParam String n) { store.sorted(own(n)); }
  @PostMapping("/20") void c0(@RequestParam String n) { store.sorted(real(n)); } //~D211
  @PostMapping("/21") void c1(@RequestParam String n, boolean w) { store.sorted(w ? n : Texts.format("{}", n)); } //~D211
  @PostMapping("/22") void c2(@RequestParam String n, boolean w) { String t = n; if (w) { t = Texts.format("{}", n); } store.sorted(t); } //~D211
  private String own(String n) { return Texts.format("{}-{}", n, 1); }
  private String real(String n) { return n + Texts.format("{}-{}", n, 1); }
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
