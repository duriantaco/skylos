"""Request data that reaches a dangerous call through a method of the project.

``//~D215`` marks the line of an expected finding. Every other line is quiet.
"""

import re

import pytest

pytest.importorskip("tree_sitter_java")

from skylos.visitors.languages.java import helper_sinks, scan_java_file, source_helpers

RULES = {"SKY-D203", "SKY-D211", "SKY-D212", "SKY-D215", "SKY-D216"}

PROJECTS = {
    "cross_file": {
        "src/main/java/a/web/C.java": """\
package a.web;
import a.svc.*;
import a.svc.Files2;
import a.svc.Store;
import a.svc.StoreApi;
import a.svc.Client;
import a.svc.Cmd;
import org.springframework.web.bind.annotation.*;
import java.util.*;
import java.nio.file.*;
import java.net.*;
@RestController
public class C {
  private final Store store = new Store();
  private StoreApi api;
  private Client client;
  private static final Set<String> OK = Set.of("a", "b");
  @GetMapping("/1") public Object a1(@RequestParam String p) throws Exception { return store.read(p); } //~D215
  @GetMapping("/2") public Object a2(@RequestParam String p) throws Exception { return this.store.read(p); } //~D215
  @GetMapping("/3") public Object a3(@RequestParam String p) throws Exception { return new Store().read(p); } //~D215
  @GetMapping("/4") public Object a4(@RequestParam String p) throws Exception { Store s = new Store(); return s.read(p); } //~D215
  @GetMapping("/5") public Object a5(@RequestParam String p) throws Exception { return Store.load(p); } //~D215
  @GetMapping("/6") public Object a6(@RequestParam String p) throws Exception { return api.read(p); } //~D215
  @GetMapping("/7") public Object a7(@RequestParam String p) throws Exception { return store.read("a.txt"); }
  @GetMapping("/8") public Object a8(@RequestParam String p) throws Exception { if (!OK.contains(p)) { return null; } return store.read(p); }
  @GetMapping("/9") public Object a9(@RequestParam String p) throws Exception { return store.checked(p); }
  @GetMapping("/10") public Object b0(@RequestParam int p) throws Exception { return store.byId(p); }
  @GetMapping("/11") public Object b1(@RequestParam String p) throws Exception { return store.byId(p); } //~D215
  @GetMapping("/12") public Object b2(@RequestParam String p) throws Exception { return store.second(p, "a.txt"); }
  @GetMapping("/13") public Object b3(@RequestParam String p) throws Exception { return store.second("a.txt", p); } //~D215
  @GetMapping("/14") public Object b4(@RequestParam String p) throws Exception { return store.other(p); }
  @GetMapping("/15") public Object b5(@RequestParam String p) throws Exception { return store.deep(p); } //~D215
  @GetMapping("/16") public Object b6(@RequestParam String p) throws Exception { return store.loop(p); } //~D215
  @GetMapping("/17") public Object b7(@RequestParam String p) throws Exception { return store.missing(p); }
  @GetMapping("/18") public Object b8(@RequestParam String p) throws Exception { Path f = Paths.get("/srv").resolve(p).normalize(); if (!f.startsWith("/srv")) { return null; } return store.open(f); }
  @GetMapping("/19") public Object b9(@RequestParam String p) throws Exception { return store.open(Paths.get("/srv").resolve(p)); } //~D215
  @GetMapping("/20") public Object c0(@RequestParam String p) throws Exception { return client.get("https://api.example.com/" + p); }
  @GetMapping("/21") public Object c1(@RequestParam String p) throws Exception { return client.get(p); } //~D216
  @GetMapping("/22") public Object c2(@RequestParam String p) throws Exception { return client.item(p); }
  @GetMapping("/23") public Object c3(@RequestParam String p) throws Exception { return Cmd.runtime(p); }
  @GetMapping("/24") public Object c4(@RequestParam String p) throws Exception { return Cmd.builder(p); } //~D212
  @GetMapping("/25") public Object c5(@RequestParam String p) throws Exception { Runnable r = () -> { store.read(p); }; return r; } //~D215
  @GetMapping("/26") public Object c6(@RequestParam String p) throws Exception { Store store = null; return store.read(p); } //~D215
  @GetMapping("/27") public Object c7(@RequestParam String p) throws Exception { Map<String, String> store = new HashMap<>(); return store.get(p); }
  @GetMapping("/28") public Object c8(@RequestParam String p) throws Exception { return Cmd.query(p); }
  @GetMapping("/29") public Object c9(@RequestParam String p) throws Exception { return Cmd.built(p); } //~D211
}
""",
        "src/main/java/a/svc/Store.java": """\
package a.svc;
import java.io.*;
import java.nio.file.*;
public class Store {
  public Object read(String n) throws Exception { return new FileInputStream("/srv/" + n).read(); }
  public static Object load(String n) throws Exception { return Files.readString(Path.of("/srv", n)); }
  public Object checked(String n) throws Exception { Path f = Paths.get("/srv").resolve(n).normalize(); if (!f.startsWith("/srv")) { throw new IOException(); } return Files.readString(f); }
  public Object byId(int n) throws Exception { return new FileInputStream("/srv/" + n).read(); }
  public Object byId(String n) throws Exception { return new FileInputStream("/srv/" + n).read(); }
  public Object second(String a, String b) throws Exception { System.out.println(a); return new FileInputStream("/srv/" + b).read(); }
  public Object other(String n) throws Exception { System.out.println(n); return new FileInputStream("/srv/a.txt").read(); }
  public Object deep(String n) throws Exception { return inner(n.trim()); }
  private Object inner(String n) throws Exception { return read(n + ".txt"); }
  public Object loop(String n) throws Exception { if (n.length() > 3) { return loop(n.substring(1)); } return read(n); }
  public Object open(Path n) throws Exception { return Files.readString(n); }
}
""",
        "src/main/java/a/svc/StoreApi.java": """\
package a.svc;
public interface StoreApi { Object read(String n) throws Exception; }
""",
        "src/main/java/a/svc/impl/StoreApiImpl.java": """\
package a.svc.impl;
import a.svc.StoreApi;
import java.io.*;
public class StoreApiImpl implements StoreApi {
  @Override public Object read(String n) throws Exception { return new FileInputStream("/srv/" + n).read(); }
}
""",
        "src/main/java/a/svc/Client.java": """\
package a.svc;
import java.net.*;
import org.springframework.web.client.RestTemplate;
public class Client {
  private RestTemplate rest; private String base;
  public Object get(String u) { return rest.getForObject(u, String.class); }
  public Object item(String id) { return rest.getForObject(base + "/items/" + id, String.class); }
}
""",
        "src/main/java/a/svc/Cmd.java": """\
package a.svc;
import java.sql.*;
import org.springframework.jdbc.core.JdbcTemplate;
public class Cmd {
  static Connection c; static JdbcTemplate jdbc;
  public static Object runtime(String h) throws Exception { return Runtime.getRuntime().exec("ping " + h); } //~D203
  public static Object builder(String h) throws Exception { return new ProcessBuilder("sh", "-c", "ping " + h).start(); }
  public static Object query(String h) throws Exception { return c.createStatement().executeQuery("select * from t where n='" + h + "'"); } //~D211
  public static Object built(String h) throws Exception { String q = "select * from t where n='" + h + "'"; return c.createStatement().executeQuery(q); }
}
""",
    },
    "same_file": {
        "src/main/java/a/S.java": """\
package a;
import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.sql.*;
import org.springframework.web.bind.annotation.*;
@RestController
public class S {
  Connection c; private final Repo repo = new Repo();
  @GetMapping("/1") public Object a1(@RequestParam String p) throws Exception { return read(p); }
  private Object read(String n) throws Exception { return new FileInputStream("/srv/" + n).read(); } //~D215
  @GetMapping("/2") public Object a2(@RequestParam String p) throws Exception { return fetch(p); }
  private Object fetch(String n) throws Exception { return new URL("http://" + n).openStream(); } //~D216
  @GetMapping("/3") public Object a3(@RequestParam String p) throws Exception { return fixed("a"); }
  private Object fixed(String n) throws Exception { return new FileInputStream("/srv/" + n).read(); }
  @GetMapping("/4") public Object a4(@RequestParam String p) throws Exception { return number(Integer.parseInt(p)); }
  private Object number(int n) throws Exception { return new FileInputStream("/srv/" + n).read(); }
  private Object unused(String n) throws Exception { return new FileInputStream("/srv/" + n).read(); }
  @GetMapping("/5") public Object a5(@RequestParam String p) throws Exception { return repo.run(p); }
  static class Repo { Connection c; Object run(String n) throws Exception { String q = "select '" + n + "'"; return c.createStatement().executeQuery(q); } } //~D211
  @GetMapping("/6") public Object a6(@RequestParam String p) throws Exception { return guarded(p); }
  private Object guarded(String n) throws Exception { if (n.equals("a")) { return new FileInputStream("/srv/" + n).read(); } return null; }
  @GetMapping("/7") public Object a7(@RequestParam String p) throws Exception { return over(p); }
  private Object over(int n) throws Exception { return null; }
  private Object over(String n) throws Exception { return new FileInputStream("/srv/" + n).read(); } //~D215
  @GetMapping("/8") public Object a8(@RequestParam String p) throws Exception { new Thread() { public void run() { hidden(p); } }.start(); return null; }
  private Object hidden(String n) { try { return new FileInputStream("/srv/" + n).read(); } catch (IOException e) { return null; } } //~D215
  @GetMapping("/9") public Object a9(@RequestParam String p) throws Exception { String x = p; x = "a"; return later(x); }
  private Object later(String n) throws Exception { return new FileInputStream("/srv/" + n).read(); }
}
""",
    },
    "other_type_same_name": {
        "src/main/java/a/web/D.java": """\
package a.web;
import com.vendor.Store;
import org.springframework.web.bind.annotation.*;
@RestController
public class D {
  private Store store; private a.svc.Store own;
  @GetMapping("/1") public Object a1(@RequestParam String p) throws Exception { return store.read(p); }
  @GetMapping("/2") public Object a2(@RequestParam String p) throws Exception { return own.read(p); } //~D215
}
""",
        "src/main/java/a/web/Store.java": """\
package a.web;
public class Store { public Object read(String n) throws Exception { return new java.io.FileInputStream("/srv/" + n).read(); } }
""",
        "src/main/java/a/svc/Store.java": """\
package a.svc;
public class Store { public Object read(String n) throws Exception { return new java.io.FileInputStream("/srv/" + n).read(); } }
""",
    },
}


def write(tmp_path, files):
    for name, source in {**files, "pom.xml": "<project/>"}.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")


def scan(path):
    return [f for f in scan_java_file(str(path), {})[7] if f["rule_id"] in RULES]


def marks(files):
    return {
        (name, number, f"SKY-{rule}")
        for name, source in files.items()
        for number, line in enumerate(source.splitlines(), 1)
        for rule in re.findall(r"//~(D\d+)", line)
    }


@pytest.mark.parametrize("name", PROJECTS)
def test_findings_are_on_the_marked_lines(tmp_path, name):
    files = PROJECTS[name]
    write(tmp_path, files)
    found = {
        (path, finding["line"], finding["rule_id"])
        for path in files
        for finding in scan(tmp_path / path)
        # Any command that is not fixed is reported as well, wherever it is from.
        if finding["rule_id"] != "SKY-D203" or path.endswith("Cmd.java")
    }
    assert found == marks(files)


LAYERS = {
    "src/main/java/a/UserController.java": """\
package a;
import org.springframework.web.bind.annotation.*;
@RestController
public class UserController {
  private UserService service;
  @GetMapping("/u") public Object u(@RequestParam String name) { return service.find(name); } //~D211
  @PostMapping("/v") public Object v(@RequestBody UserForm form) { return service.findForm(form); } //~D211
  @GetMapping("/w") public Object w(@RequestParam String name) { return service.safe(name); }
}
""",
    "src/main/java/a/UserService.java": """\
package a;
public class UserService {
  private UserRepo repo;
  public Object find(String n) { return repo.byName(n); }
  public Object findForm(UserForm f) { return repo.byName(f.getEmail()); }
  public Object safe(String n) { return repo.byId(Integer.parseInt(n)); }
}
""",
    "src/main/java/a/UserRepo.java": """\
package a;
import org.springframework.jdbc.core.JdbcTemplate;
public class UserRepo {
  private JdbcTemplate jdbc;
  public Object byName(String n) { return jdbc.queryForList("select * from u where n='" + n + "'"); }
  public Object byId(int id) { return jdbc.queryForList("select * from u where id=" + id); }
}
""",
}


def test_finding_names_the_method_behind_two_layers(tmp_path):
    write(tmp_path, LAYERS)
    findings = scan(tmp_path / "src/main/java/a/UserController.java")
    assert [finding["line"] for finding in findings] == [6, 7]
    assert all("UserRepo.byName (UserRepo.java:5)" in f["message"] for f in findings)
    assert not any("place" in finding for finding in findings)


def test_a_chain_longer_than_the_limit_is_not_followed(tmp_path, monkeypatch):
    write(tmp_path, LAYERS)
    monkeypatch.setattr(helper_sinks, "_MAX_DEPTH", 1)
    assert scan(tmp_path / "src/main/java/a/UserController.java") == []


def test_other_files_are_only_read_for_request_data(tmp_path, monkeypatch):
    write(tmp_path, LAYERS)
    monkeypatch.setattr(
        source_helpers.JavaSourceHelpers,
        "sink_owners",
        lambda *args: pytest.fail("nothing in the service comes from a request"),
    )
    assert scan(tmp_path / "src/main/java/a/UserService.java") == []
