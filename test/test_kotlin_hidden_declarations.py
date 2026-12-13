"""Unused ``private`` properties and ``internal`` code in Kotlin."""

from __future__ import annotations

import json

import pytest

from skylos.analyzer import analyze

KINDS = ("unused_functions", "unused_classes", "unused_variables")


def unused(tmp_path, files: dict[str, str]) -> set[str]:
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    report = json.loads(analyze(str(tmp_path), conf=60))
    return {
        item["name"].split(".")[-1] for kind in KINDS for item in report.get(kind, [])
    }


def in_class(member: str, *, used: str = "1", head: str = "class A") -> str:
    return (
        f"package a\n\n{head} {{\n    {member}\n    fun go() = {used}\n}}\n\n"
        "fun main() { println(A().go()) }\n"
    )


SOURCE = "src/main/kotlin/A.kt"


@pytest.mark.parametrize(
    "member",
    [
        "private val x = 1",
        "private var x: Int? = null",
        "private lateinit var x: B",
        "private val x = 1 // x",
        "private val x get() = compute()",
        "private val x by lazy { compute() }",
        "private val x by lazy(LazyThreadSafetyMode.NONE) { compute() }",
        "private val x = { counter++ }",
        "private val x = { a: Int -> compute(a) }",
        'private val x = Regex("a+")',
        "private val x = LoggerFactory.getLogger(A::class.java)",
        'private val x: Map<String, Int> = mapOf(\n        "a" to 1,\n    )',
        "private val String.x: Int get() = length",
        "internal val x = 1",
        'companion object {\n        private const val x = "a"\n    }',
    ],
)
def test_unused_hidden_property_is_reported(tmp_path, member):
    assert unused(tmp_path, {SOURCE: in_class(member)}) == {"x"}


@pytest.mark.parametrize(
    ("member", "used"),
    [
        ("private val x = 1", "x"),
        ("private val x = 1", '"a $x"'),
        ("private val x = 1", "this.x"),
        ("private val x = 1", "this::x"),
        ("private var x = 1", "2.also { x = it }"),
        ("private val x = 1", 'A::class.java.getDeclaredField("x")'),
        ("private val x by option()", "1"),
        ("private val x = scope.launch { go() }", "1"),
        ("private val x = Binder(registry)", "1"),
        ("private val x = Binder()", "1"),
        ("private val x = counter++", "1"),
        ("private val x = listOf(--counter)", "1"),
        ("private val x = LoggerFactory.getLogger(register())", "1"),
        ("private val x by lazy(createLock()) { compute() }", "1"),
        ("private val x by lazy { 1 }.also { register() }", "1"),
        ("private val x = ({ register() })()", "1"),
        ("private val x = when (on) { true -> { register() }; else -> 1 }", "1"),
        ("private val x = if (on) start() else 1", "1"),
        ("@Inject private lateinit var x: B", "1"),
        ("@field:Inject\n    private lateinit var x: B", "1"),
        ("private val x = 1L\n    external fun start()", "1"),
        ("companion object { private const val serialVersionUID = 1L }", "1"),
        ("private val inner = 1", "inner"),
        ("protected val x = 1", "1"),
        ("val x = 1", "1"),
    ],
)
def test_property_with_another_use_or_an_effect_is_live(tmp_path, member, used):
    assert unused(tmp_path, {SOURCE: in_class(member, used=used)}) == set()


@pytest.mark.parametrize(
    ("head", "found"),
    [
        ("class A(private val b: B = B())", {"b"}),
        ("class A(\n    private val b: B = B(),\n    val c: Int = 1,\n)", {"b"}),
        ("class A @Inject constructor(private val b: B)", {"b"}),
        ("@Service class A(private val b: B)", {"b"}),
        ("class A(b: B = B())", set()),
        ("class A(val b: B = B())", set()),
        ("class A(private val b: B = B()) : B by b", set()),
        ('class A(\n    @Named("x") private val b: B,\n)', set()),
        ("data class A(\n    private val b: Int = 1,\n)", set()),
        ("@JvmInline value class A(private val b: Int = 1)", set()),
        ("@Entity class A(private val b: Int = 1)", set()),
        ("class A(private val _unused: B = B())", set()),
    ],
)
def test_private_constructor_property(tmp_path, head, found):
    source = in_class("fun other() = 2", head=head)
    assert unused(tmp_path, {SOURCE: source}) == found


INTERNAL = [
    ("internal fun target() = 1", True),
    ("internal suspend inline fun <reified T> T.target() = 1", True),
    ("internal class target(val a: Int)", True),
    ("internal object target { const val A = 1 }", True),
    ("class C {\n    internal fun target() = 1\n}", True),
    ("fun target() = 1", False),
    ("@Composable\ninternal fun target() {}", False),
    ("@Preview @Composable internal fun target() {}", False),
    ("@PublishedApi internal fun target() = 1", False),
    ("internal fun Application.target() {}", False),
    ("internal operator fun Int.target(a: B) = 1", False),
    ("internal expect fun target(): Long", False),
    ("internal actual fun target(): Long = 1", False),
    ("internal class target : Service() {}", False),
    ("internal class target(\n    val a: Int,\n) : Base(a) {}", False),
    ("@Configuration\ninternal class target { @Bean fun a() = 1 }", False),
    ("internal class target {\n    @Test\n    fun works() {}\n}", False),
]


@pytest.mark.parametrize(("declaration", "reported"), INTERNAL)
def test_internal_declaration_nothing_names(tmp_path, declaration, reported):
    source = f"package a\n\n{declaration}\n\nfun main() {{ C() }}\n"
    assert ("target" in unused(tmp_path, {SOURCE: source})) is reported


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("src/main/kotlin/B.kt", "package a\nfun b() = target()\n"),
        ("src/test/kotlin/B.kt", "package a\nfun b() = target()\n"),
        ("src/main/kotlin/B.kt", 'package b\nfun b() = Class.forName("a.target")\n'),
        (
            "src/main/java/B.java",
            "package a;\nclass B { int b() { return AKt.target(); } }\n",
        ),
        ("src/main/AndroidManifest.xml", '<a><b android:name=".target"/></a>\n'),
        ("src/main/resources/application.conf", "modules = [ a.AKt.target ]\n"),
        ("src/main/resources/META-INF/services/a.S", "a.target\n"),
    ],
)
def test_internal_declaration_named_in_another_file_is_live(tmp_path, name, text):
    if "forName" in text:
        text = text.replace("a.target", "a.Target")
        files = {SOURCE: "package a\ninternal class Target\n", name: text}
    else:
        files = {SOURCE: "package a\ninternal fun target() = 1\n", name: text}
    assert not {"target", "Target"} & unused(tmp_path, files)


def test_partial_config_scan_cannot_prove_internal_code_is_unused(
    tmp_path, monkeypatch
):
    from skylos.deadcode import kotlin_hidden_names

    monkeypatch.setattr(kotlin_hidden_names, "_MAX_FILE_BYTES", 120)
    files = {
        SOURCE: "package a\ninternal fun target() = 1\nprivate val other = 1\n",
        "src/main/resources/application.conf": "#"
        + " " * 120
        + "\nmodules = [ a.AKt.target ]\n",
    }
    assert unused(tmp_path, files) == {"other"}


@pytest.mark.parametrize(
    "path",
    [
        "src/test/kotlin/A.kt",
        "src/commonTest/kotlin/A.kt",
        "src/testFixtures/kotlin/A.kt",
        "buildSrc/src/main/kotlin/A.kt",
    ],
)
def test_internal_code_in_tests_and_build_files_is_left_alone(tmp_path, path):
    assert unused(tmp_path, {path: "package a\ninternal fun target() = 1\n"}) == set()


def test_one_line_annotation_belongs_to_its_own_function(tmp_path):
    source = (
        "package a\n\n@Scheduled fun first() = 1\nprivate fun second() = 2\n"
        "@[Inject Named]\nprivate fun third() = 3\n"
    )
    assert unused(tmp_path, {SOURCE: source}) == {"second"}


def test_function_named_like_a_soft_keyword_is_live(tmp_path):
    source = "package a\n\nprivate fun open() = 2\n\nfun main() { open() }\n"
    assert unused(tmp_path, {SOURCE: source}) == set()


@pytest.mark.parametrize(
    ("declaration", "use"),
    [
        ("internal const val TARGET = 1", "import a.TARGET\n\nfun b() = TARGET"),
        ("internal fun target() = 1", "import a.target\n\nfun b() = target()"),
        ("internal fun target() = 1", "import a.target as go\n\nfun b() = go()"),
        (
            "internal fun target(a: Int) = a\n\ninternal fun target(a: String) = a",
            "import a.target\n\nfun b() = target(1)",
        ),
        (
            """internal class Left { fun target() = 1 }

internal class Right { internal fun target() = 2 }""",
            "import a.*\n\nfun b(x: Left, y: Right) = x.target() + y.target()",
        ),
        ("internal class Target", "import a.Target\n\nfun b() = listOf<Target>()"),
        ("internal object Target", "import a.Target\n\nval b = Target::class"),
    ],
)
def test_internal_code_used_through_an_import_is_live(tmp_path, declaration, use):
    files = {
        SOURCE: f"package a\n\n{declaration}\n",
        "src/main/kotlin/B.kt": f"package b\n\n{use}\n\nfun main() {{ println(b()) }}\n",
    }
    assert not {"target", "Target", "TARGET"} & unused(tmp_path, files)


def test_private_property_that_shares_its_name_is_live_where_it_is_used(tmp_path):
    files = {
        SOURCE: in_class('private val tag = "a"', used="tag"),
        "src/main/kotlin/B.kt": (
            "package a\n\nclass B {\n    private val tag = 1\n"
            "    fun go() = tag\n}\n\nfun b() = B().go()\n"
        ),
        "src/main/kotlin/C.kt": "package c\n\nfun main() { println(a.b()) }\n",
    }
    assert "tag" not in unused(tmp_path, files)


@pytest.mark.parametrize(
    ("path", "code"),
    [
        (
            "src/main/java/Reflect.java",
            (
                "package a; public class Reflect { public Object field() throws Exception "
                '{ return A.class.getDeclaredField("kept"); } }'
            ),
        ),
        (
            "src/main/kotlin/Reflect.kt",
            (
                'package a\nfun field() = A::class.java.getDeclaredField("kept")\n'
                'fun other() = A::class.java.getDeclaredField("gone" + "Suffix")\n'
                'fun description() = "gone"\n'
            ),
        ),
    ],
)
def test_private_property_read_by_reflection_from_another_file(tmp_path, path, code):
    files = {
        SOURCE: in_class("private val kept = 1\n    private val gone = 2"),
        path: code,
    }
    assert unused(tmp_path, files) == {"gone"}


@pytest.mark.parametrize("scanned", ["", "src/main/kotlin/a", "src/main/kotlin/a/A.kt"])
def test_scan_of_a_part_sees_uses_in_the_rest(tmp_path, scanned):
    files = {
        "build.gradle.kts": 'plugins { kotlin("jvm") }\n',
        "src/main/kotlin/a/A.kt": (
            "package a\n\ninternal fun target() = 1\n\ninternal fun dead() = 2\n"
        ),
        "src/main/kotlin/b/B.kt": (
            "package b\n\nimport a.target\n\nfun main() { println(target()) }\n"
        ),
    }
    unused(tmp_path, files)
    report = json.loads(analyze(str(tmp_path / scanned), conf=60))
    assert [row["simple_name"] for row in report["unused_functions"]] == ["dead"]
