"""Unused imports, private fields and public methods in Java.

``//~DEAD`` marks a line that must be reported. Every other line is quiet.
"""

import json

import pytest

pytest.importorskip("tree_sitter_java")

from skylos.analyzer import analyze

PROJECTS = {
    "imports": {
        "pom.xml": """\
<project/>
""",
        "src/main/java/a/I.java": """\
package a;
import java.util.List; //~DEAD
import java.util.Map;
import java.util.Set;
import java.util.Deque;
import java.util.ArrayDeque;
import java.util.Locale; //~DEAD
import java.util.Optional;
import java.util.Currency; //~DEAD
import java.util.concurrent.*;
import java.util.Map.Entry;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.function.Supplier;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.io.Closeable;
import java.io.EOFException;
import java.io.FileNotFoundException;
import java.nio.file.NoSuchFileException;
import java.time.Instant;
import java.time.Year;
import java.time.Month; //~DEAD
import java.time.Duration;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.net.URI;
import java.net.URL;
import static java.util.Collections.emptyList;
import static java.util.Collections.emptySet; //~DEAD
import static java.util.Map.entry;
import static java.lang.Math.PI;
import static java.lang.Math.max;
import static java.lang.Math.*;
import x.Marker;
import x.Nested;
import x.Outer;
import x.Seen;
import x.Coded; //~DEAD
/** Uses {@link Optional} and a Currency, {@code Coded} too.
 * @see Seen#go(int)
 */
@Marker
public class I<T extends Closeable> implements Supplier<Object> {
  // Locale was used here: Locale.getDefault()
  /** {@linkplain NoSuchFileException
   * the missing file} */
  static final Object KIND = URI.class;
  public Object get() { return "the Month is over"; }
  Map<String, Set<String>> m(@Nested.Deep String a, URL... urls) throws IOException {
    Deque<String> d = new ArrayDeque<>(); d.add("x");
    Object o = d;
    if (o instanceof TreeMap t) { System.out.println(t); }
    try { System.out.println((BigDecimal) o); } catch (EOFException | UncheckedIOException e) { }
    Function<Object, Object> f = Instant::ofEpochMilli;
    Function<Object, Object> g = (Object x) -> new Outer.Inner();
    Year[] years = {}; java.util.Optional.<BigInteger>empty();
    for (Entry<String, String> e : null) { System.out.println(entry(e, PI)); }
    Function<Integer, Object> h = Duration::ofDays; java.util.function.IntBinaryOperator k = (p, q) -> max(p, q);
    return emptyList();
  }
  /** Reads.
   * @throws FileNotFoundException never */
  void n() { }
  public static void main(String[] args) throws Exception { new I<>().m("a"); new I<>().n(); }
}
""",
        "src/main/java/a/package-info.java": """\
@Marker
package a;
import x.Marker;
import x.Gone; //~DEAD
""",
        "src/main/java/a/Broken.java": """\
package a;
import java.util.List;
import java.util.Map;
public class Broken { void f( { List } }
""",
        "src/main/java/a/Varargs.java": """\
package a;
import java.util.List;
public class Varargs {
  public static void main(String[] args) { System.out.println(new Varargs().join("a", "b")); one("a"); }
  String join(String @Nullable ... items) { return items[0]; }
  static void one(String... items) { }
  static void none(String @Nullable ... items) { } //~DEAD
}
""",
    },
    "fields": {
        "pom.xml": """\
<project/>
""",
        "src/main/java/a/S.java": """\
package a;
import java.util.*;
import java.util.concurrent.atomic.*;
import org.slf4j.*;
import org.springframework.stereotype.Service;
import org.springframework.beans.factory.annotation.*;
@Service
public class S {
  private static final Logger log = LoggerFactory.getLogger(S.class); //~DEAD
  private static final long serialVersionUID = 1L;
  private static final int LIMIT = 3, OTHER = 4;
  private static final int GONE = 5; //~DEAD
  private final Map<String, String> cache = new HashMap<>(); //~DEAD
  private final Object plugin = Plugins.register(S.class);
  private final Object made = new Plugin();
  private final Runnable later = () -> Plugins.register(null); //~DEAD
  @Autowired private Object injected;
  @Value("${x}") private String value;
  private final Object service;
  private int onlyWritten;
  private int shadowed; //~DEAD
  private int byThis, byLambda, byInner, byAnonymous, byOuter, byUpdate, byOther;
  private static int byName;
  private int fromReflection;
  private volatile int state; private Object byRefs;
  static final AtomicIntegerFieldUpdater<S> U = AtomicIntegerFieldUpdater.newUpdater(S.class, "state");
  public S(Object service) { this.service = service; onlyWritten = 1; }
  public int go(S other, int shadowed) {
    Runnable r = () -> System.out.println(byLambda); java.util.function.Supplier<String> q = this.byRefs::toString; q.get();
    r.run(); byUpdate++;
    Object o = new Object() { int n() { return byAnonymous; } }; //~DEAD
    System.out.println(o + "" + LIMIT + U + OTHER + byName + new Inner().n());
    return shadowed + this.byThis + other.byOther;
  }
  class Inner { private int own; private int lost; int n() { return byInner + S.this.byOuter + own; } }
}
""",
        "src/main/java/a/Shadow.java": """\
package a;
import org.springframework.stereotype.Component;
@Component
public class Shadow {
  private int a; //~DEAD
  private int b;
  private int c;
  private int d; //~DEAD
  public int go(Object o) {
    for (int a = 0; a < 3; a++) { System.out.println(a); }
    { int b = 1; System.out.println(b); }
    if (o instanceof Integer c) { System.out.println(c); }
    Runnable r = () -> { int d = 1; System.out.println(d); }; r.run();
    return b;
  }
}
""",
        "src/main/java/a/Data.java": """\
package a;
public class Data {
  private String name;
  private int age = 3;
  private static final String TYPE = "x"; //~DEAD
  transient private int cached;
}
""",
        "src/main/java/a/Lom.java": """\
package a;
import lombok.*;
import org.springframework.stereotype.Service;
@Service @RequiredArgsConstructor
public class Lom { private final Object repo; private final Object other; }
""",
        "src/main/java/a/Gen.java": """\
package a;
import org.springframework.stereotype.Service;
@Service @lombok.Getter
public class Gen { private Object repo; }
""",
        "src/main/java/a/Nat.java": """\
package a;
public class Nat { private static int handle; static native void init(); public static void main(String[] a) { init(); } }
""",
        "src/main/java/a/Keep.java": """\
package a;
@SuppressWarnings({"unused", "rawtypes"})
public class Keep { private static int kept; static class In { private static int also; } static Object in = new In(); }
""",
        "src/main/java/a/Main.java": """\
package a;
import a.Data;
public class Main {
  private int left; //~DEAD
  private static String[] names[]; //~DEAD
  private static String used;
  static { used = "a"; }
  public static void main(String[] args) throws Exception {
    System.out.println(new Main() + new Data().toString() + Reflect.read());
    new S(null).go(null, 1); new Shadow().go(null); new Lom(); new Gen(); new Keep(); Color.RED.go(); new P(1).go();
  }
}
""",
        "src/main/java/a/Reflect.java": """\
package a;
public class Reflect {
  private static int hidden;
  static Object read() throws Exception { return S.class.getDeclaredField("fromReflection").get(null) + "" + Reflect.class.getDeclaredField("hidden"); }
}
""",
        "src/main/java/a/Color.java": """\
package a;
public enum Color { RED(1), BLUE(2); private static final int MAX = 1; //~DEAD
  private final int code; private int data; Color(int c) { code = c; } void go() { } }
""",
        "src/main/java/a/P.java": """\
package a;
public record P(int x) { private static final int MIN = 0; //~DEAD
  void go() { } }
""",
    },
    "application": {
        "pom.xml": """\
<project><build><plugins><plugin><artifactId>spring-boot-maven-plugin</artifactId></plugin></plugins></build></project>
""",
        "src/main/java/a/App.java": """\
package a;
import org.springframework.boot.autoconfigure.SpringBootApplication;
@SpringBootApplication
public class App { public static void main(String[] args) { new Svc().used(); new Over().run1(1); new Sub().inherited(); Task t = new Task(); t.hashCode(); Gr g = new Gr(); g.hashCode(); System.out.println(new Dto().hashCode() + Shape.A.name() + new Rec(1) + new Lit().hashCode() + Lit.class + new Emb().hashCode() + new Job().hashCode() + new Hook().hashCode() + new Ent().hashCode() + new Text().hashCode() + new Cmp().hashCode()); } }
""",
        "src/main/java/a/Svc.java": """\
package a;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.scheduling.annotation.*;
@Service
public class Svc {
  public void used() { }
  public void stale() { } //~DEAD
  public static int staleStatic(int a) { return a; } //~DEAD
  @Transactional public void staleTx() { } //~DEAD
  @Scheduled(fixedRate = 1) public void tick() { }
  @Custom public void marked() { }
  protected void hook() { }
  public String getTitle() { return ""; }
  public boolean isOpen() { return true; }
  public void setTitle(String t) { }
  public static Svc of(String s) { return null; }
  public static Svc valueOf(String s) { return null; }
  public void shutdown() { } public void close() { }
  public static Svc provider() { return null; }
  public void afterUnmarshal(Object u, Object p) { }
  public Svc() { }
}
""",
        "src/main/java/a/Over.java": """\
package a;
public class Over {
  public void run1(int a) { run1(a, "x"); }
  public void run1(int a, String b) { }
  public void run1(int a, String b, int c) { } //~DEAD
}
""",
        "src/main/java/a/Base.java": """\
package a;
public class Base { public void inherited() { } public void maybe() { } }
""",
        "src/main/java/a/Sub.java": """\
package a;
public class Sub extends Base implements lib.Outside { public void ofOutside() { } }
""",
        "src/main/java/a/Task.java": """\
package a;
public class Task { public void fromSeedData() { } }
""",
        "src/main/resources/data.sql": """\
insert into job values ('task', 'fromSeedData');
""",
        "src/main/java/a/Gr.java": """\
package a;
public class Gr { public void calledInGroovy() { } public void calledInKotlin() { } }
""",
        "src/main/groovy/a/X.groovy": """\
new Holder().g.calledInGroovy()
""",
        "src/main/kotlin/a/Y.kt": """\
package a
fun main() { holder.calledInKotlin() }
""",
        "src/main/java/a/Dto.java": """\
package a;
import lombok.Data;
@Data public class Dto { private String first; public String label() { return first; } }
""",
        "src/main/resources/templates/dto.html": """\
<p th:text="${dto.label()}"></p>
""",
        "src/main/java/a/Shape.java": """\
package a;
public enum Shape { A { public int area() { return 1; } }; public int area() { return 0; } public int sides() { return 3; } } //~DEAD
""",
        "src/main/java/a/Rec.java": """\
package a;
public record Rec(int x) { public int doubled() { return x * 2; } } //~DEAD
""",
        "src/main/java/a/Lit.java": """\
package a;
public class Lit { public void byClassObject() { } }
""",
        "src/main/java/a/Emb.java": """\
package a;
public class Emb { public void run2() { Runnable r = new Runnable() { public void run() { go(); } public void go() { } }; r.run(); } } //~DEAD
""",
        "src/main/java/a/Job.java": """\
package a;
@org.springframework.stereotype.Component("nightly")
public class Job { public void execute1() { } }
""",
        "src/main/java/a/Caller.java": """\
package a;
@org.springframework.stereotype.Component
public class Caller { @org.springframework.security.access.prepost.PreAuthorize("@nightly.execute1()") @Custom public void x() { } }
""",
        "src/main/java/a/Hook.java": """\
package a;
public class Hook { native void init(); public void fromNative() { } }
""",
        "src/main/java/a/Ent.java": """\
package a;
@javax.persistence.Entity public class Ent { public void touch() { } }
""",
        "src/main/java/a/Text.java": """\
package a;
public class Text { public void namedInString() { } String s = "namedInString"; }
""",
        "src/main/java/a/Cmp.java": """\
package a;
public class Cmp implements Comparable<Cmp> { public int compareTo(Cmp c) { return 0; } public void extra() { } }
""",
        "src/main/java/a/Api.java": """\
package a;
public interface Api { void one(); default void two() { } static void three() { } }
""",
    },
    "library": {
        "pom.xml": """\
<project><packaging>jar</packaging></project>
""",
        "src/main/java/a/Lib.java": """\
package a;
public class Lib {
  public void api() { } protected void hook() { }
  static class Hidden { public void gone() { } public void used() { } public String getX() { return ""; } } //~DEAD
  public static class Shown { public void api() { } }
  private static class Impl implements Runnable { public void run() { } public void extra() { } }
  static class Parent { public void open() { } }
  public static class Child extends Parent { }
  public void go() { new Hidden().used(); new Impl().run(); new Child(); }
}
""",
        "src/main/java/a/Pkg.java": """\
package a;
class Pkg { public void gone() { } public static void used() { } //~DEAD
  public static class In { public void gone2() { } } } //~DEAD
""",
        "src/main/java/a/Use.java": """\
package a;
public class Use { public void api() { Pkg.used(); System.out.println(new Pkg.In()); } }
""",
    },
    "gradle_app": {
        "build.gradle": """\
plugins { id 'java'
 id 'org.springframework.boot' version '3.2.0' }
""",
        "src/main/java/a/M.java": """\
package a;
public class M { public void gone() { } public static void main(String[] a) { new M(); } } //~DEAD
""",
    },
    "gradle_kts_app": {
        "build.gradle.kts": """\
plugins {
    java
    application
}
""",
        "src/main/java/a/M.java": """\
package a;
public class M { public void gone() { } public static void main(String[] a) { new M(); } } //~DEAD
""",
    },
    "gradle_not_applied": {
        "build.gradle": """\
plugins { id 'org.springframework.boot' version '3.2.0' apply false }
""",
        "src/main/java/a/M.java": """\
package a;
public class M { public void api() { } }
""",
    },
    "gradle_published": {
        "build.gradle": """\
plugins { id 'application'
 id 'maven-publish' }
""",
        "src/main/java/a/M.java": """\
package a;
public class M { public void api() { } }
""",
    },
    "gradle_commented": {
        "build.gradle": """\
// plugins { id 'application' }
/* id 'war' */
plugins { id 'java' }
""",
        "src/main/java/a/M.java": """\
package a;
public class M { public void api() { } }
""",
    },
    "modules": {
        "pom.xml": """\
<project><packaging>pom</packaging><modules><module>core</module><module>web</module></modules><build><pluginManagement><plugins><plugin><artifactId>spring-boot-maven-plugin</artifactId></plugin></plugins></pluginManagement></build></project>
""",
        "core/pom.xml": """\
<project><artifactId>core</artifactId></project>
""",
        "core/src/main/java/c/Core.java": """\
package c;
public class Core { public void api() { } public void used() { } }
""",
        "web/pom.xml": """\
<project xmlns="http://maven.apache.org/POM/4.0.0"><packaging>war</packaging></project>
""",
        "web/src/main/java/w/Pages.java": """\
package w;
public class Pages { public void gone() { } public void go() { new c.Core().used(); } @org.x.Mark public void in() { go(); } } //~DEAD
""",
    },
    "boot_library": {
        "pom.xml": """\
<project><build><plugins><plugin><artifactId>spring-boot-maven-plugin</artifactId><configuration><skip>true</skip></configuration></plugin></plugins></build></project>
""",
        "src/main/java/a/M.java": """\
package a;
public class M { public void api() { } }
""",
    },
    "no_build_file": {
        "src/main/java/a/M.java": """\
package a;
public class M { public void api() { } }
""",
    },
    "broken_pom": {
        "pom.xml": """\
<project><packaging>war</packaging>
""",
        "src/main/java/a/M.java": """\
package a;
public class M { public void api() { } }
""",
    },
}


def write(root, files):
    for name, source in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")


def unused(root, scanned=None):
    result = json.loads(analyze(str(scanned or root), conf=60))
    return {
        (finding["file"].replace("\\", "/").rpartition("/")[2], finding["line"])
        for key, findings in result.items()
        if key.startswith("unused_") and isinstance(findings, list)
        for finding in findings
    }


def marks(files):
    return {
        (name.rpartition("/")[2], number)
        for name, source in files.items()
        for number, line in enumerate(source.splitlines(), 1)
        if "//~DEAD" in line
    }


@pytest.mark.parametrize("name", PROJECTS)
def test_unused_names_are_on_the_marked_lines(tmp_path, name):
    write(tmp_path, PROJECTS[name])
    assert unused(tmp_path) == marks(PROJECTS[name])


POM = "<project><packaging>war</packaging></project>"
PAGE = "src/main/java/a/Page.java"
APPLICATION = {
    "pom.xml": POM,
    PAGE: "package a;\npublic class Page { public void gone() { } Object o = new Page(); }\n",
}


def test_an_uncalled_method_of_an_application_is_unused(tmp_path):
    write(tmp_path, APPLICATION)
    assert ("Page.java", 2) in unused(tmp_path)


def test_method_reference_evaluates_its_receiver_immediately(tmp_path):
    files = {
        "Main.java": """\
public class Main {
  private static final Runnable bound = register()::run;
  private static final Runnable created = new Job()::run;
  private static final Runnable deferred = () -> register().run(); //~DEAD
  private static final Runnable plain = Main::later; //~DEAD
  static Job register() { return new Job(); }
  static void later() {}
  static class Job {
    Job() { System.out.println("registered"); }
    void run() {}
  }
  public static void main(String[] args) {}
}
"""
    }
    write(tmp_path, files)
    assert unused(tmp_path) == marks(files)


def test_a_scan_of_one_folder_does_not_show_who_calls(tmp_path):
    write(tmp_path, APPLICATION)
    assert ("Page.java", 2) not in unused(tmp_path, tmp_path / "src/main/java/a")


@pytest.mark.parametrize(
    "name, text",
    [
        ("src/main/resources/beans.xml", '<bean id="x" init-method="gone"/>'),
        ("src/main/resources/jobs.yml", "task: a.Page"),
        ("src/main/resources/application.properties", "run=page.gone"),
        ("src/main/webapp/index.jsp", "${page.gone()}"),
        (
            "src/main/java/a/Finder.java",
            'package a; class Finder { String s = "gone"; }',
        ),
        (
            "src/main/java/a/Finder.java",
            "package a; class Finder { Object o = Page.class; }",
        ),
        ("src/main/java/a/Sub.java", "package a; class Sub extends Page { }"),
    ],
)
def test_a_name_outside_of_calls_keeps_the_method(tmp_path, name, text):
    write(tmp_path, {**APPLICATION, name: text})
    assert ("Page.java", 2) not in unused(tmp_path)


def test_a_method_called_from_another_module_is_used(tmp_path):
    files = {
        "pom.xml": "<project><packaging>pom</packaging></project>",
        "core/pom.xml": POM,
        "core/" + PAGE: APPLICATION[PAGE],
        "web/pom.xml": POM,
        "web/src/main/java/w/Use.java": (
            "package w;\nclass Use { Object o = new a.Page(); void x(a.Page p) { p.gone(); } }\n"
        ),
    }
    write(tmp_path, files)
    assert ("Page.java", 2) not in unused(tmp_path)


def test_results_do_not_depend_on_the_order_of_the_query(tmp_path):
    from skylos.visitors.languages.java.core import JavaCore

    name = "src/main/java/a/S.java"
    write(tmp_path, {name: PROJECTS["fields"][name]})
    seen = set()
    for _ in range(5):
        core = JavaCore(str(tmp_path / name), (tmp_path / name).read_bytes())
        core.scan()
        seen.add(tuple((item.name, tuple(sorted(item.calls))) for item in core.defs))
    assert len(seen) == 1
