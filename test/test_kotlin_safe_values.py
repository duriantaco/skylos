"""Which Kotlin values are proven safe, and which look-alikes must stay reported."""

from __future__ import annotations

import textwrap

import pytest

from skylos.visitors.languages.kotlin import scan_kotlin_file

SERVLET = """\
package app

import java.io.File
import java.net.URL
import java.sql.Connection
import java.util.UUID
import javax.servlet.http.HttpServlet
import javax.servlet.http.HttpServletRequest
import javax.servlet.http.HttpServletResponse
{imports}
{top}

class Report(private val db: Connection, private val verbose: Boolean) : HttpServlet() {{
{members}

    override fun doGet(req: HttpServletRequest, res: HttpServletResponse) {{
{body}
    }}
}}
"""
CONTROLLER = """\
package app

import java.sql.Connection
import java.util.UUID
import org.springframework.web.bind.annotation.*
{imports}
{top}

@RestController
class ReportController(private val db: Connection) {{
    @GetMapping("/report")
    fun report({param}) {{
        db.createStatement().executeQuery("SELECT * FROM report WHERE id = {used}")
    }}
}}
"""
INPUT = 'val x = req.getParameter("x")\n'
SQL = 'db.createStatement().executeQuery("SELECT * FROM report ORDER BY $x")'
USES = {
    "SKY-D211": SQL,
    "SKY-D212": 'ProcessBuilder("sh", "-c", x).start()',
    "SKY-D215": 'res.writer.print(File("/srv", x).readText())',
    "SKY-D216": "res.writer.print(URL(x).readText())",
    "SKY-D230": "res.sendRedirect(x)",
}
COLUMNS = 'private val columns = setOf("day", "total")'
LABELS = 'private val labels = mapOf("d" to "day", "t" to "total")'


def rules(tmp_path, source: str) -> set[str]:
    path = tmp_path / "Report.kt"
    path.write_text(source, encoding="utf-8")
    return {finding["rule_id"] for finding in scan_kotlin_file(str(path))[7]}


def servlet(body: str, members: str = COLUMNS, top: str = "", imports: str = "") -> str:
    return SERVLET.format(
        body=textwrap.indent(body, " " * 8),
        members=textwrap.indent(members, " " * 4),
        top=top,
        imports=imports,
    )


# Every entry leaves ``x`` safe where USE stands.
SAFE_FLOWS = {
    "not in, return": INPUT + "if (x !in columns) return\nUSE",
    "return on the next line": INPUT + "if (x !in columns)\n    return\nUSE",
    "block that returns": INPUT
    + "if (x !in columns) {\n    res.sendError(400)\n    return\n}\nUSE",
    "null or unknown": INPUT + "if (x == null || x !in columns) return\nUSE",
    "contains": INPUT + "if (!columns.contains(x)) throw Exception()\nUSE",
    "contains is false": INPUT + "if (columns.contains(x) == false) return\nUSE",
    "both must hold": INPUT + "if (verbose && x in columns) {\n    USE\n}",
    "either is fixed": INPUT + 'if (x == "a" || x == "b") {\n    USE\n}',
    "equals": INPUT + 'if (!"a".equals(x)) return\nUSE',
    "require": INPUT + 'require(x in columns) { "bad $x" }\nUSE',
    "check": INPUT + "check(columns.contains(x))\nUSE",
    "error": INPUT + 'if (x !in columns) error("bad $x")\nUSE',
    "run that returns": INPUT
    + "if (x !in columns) run {\n    res.sendError(400)\n    return\n}\nUSE",
    "else returns": INPUT + "if (x in columns) {\n    USE\n} else {\n    return\n}",
    "else if chain": INPUT
    + 'if (x == "a") println(1)\nelse if (x == "b") println(2)\nelse return\nUSE',
    "when statement": INPUT
    + 'when (x) {\n    "a", "b" -> println(x)\n    else -> return\n}\nUSE',
    "when branch": INPUT + "when (x) {\n    in columns -> USE\n    else -> return\n}",
    "when without subject": INPUT
    + "when {\n    x !in columns -> return\n    else -> USE\n}",
    "when binds a name": 'when (val x = req.getParameter("x")) {\n'
    "    in columns -> USE\n    else -> return\n}",
    "when value": 'val v = req.getParameter("x")\n'
    'val x = when (v) {\n    "a" -> "day"\n    else -> "total"\n}\nUSE',
    "if value": 'val v = req.getParameter("x")\n'
    'val x = if (v in columns) v else "day"\nUSE',
    "if picks constants": 'val x = if (req.getParameter("x") == "d") "DESC" else "ASC"\nUSE',
    "takeIf": 'val x = req.getParameter("x")\n'
    '    ?.trim()\n    ?.takeIf { it in columns }\n    ?: "day"\nUSE',
    "takeUnless": 'val x = req.getParameter("x").takeUnless { it !in columns } ?: "day"\nUSE',
    "first match": 'val v = req.getParameter("x")\n'
    'val x = columns.firstOrNull { it == v } ?: "day"\nUSE',
    "default when unknown": 'var x = req.getParameter("x")\n'
    'if (x !in columns) x = "day"\nUSE',
    "overwritten": 'var x = req.getParameter("x")\nx = "day"\nUSE',
    "checked inside let": 'req.getParameter("x")?.let { x ->\n'
    "    if (x !in columns) return\n    USE\n}",
    "used in a lambda": INPUT
    + "if (x !in columns) return\nlistOf(1).forEach { _ -> USE }",
    "lambda that already ran": 'var x = "day"\n'
    'listOf(1).forEach { _ -> x = req.getParameter("x") }\n'
    "if (x !in columns) return\nUSE",
    "loop continue": 'for (x in req.getParameterValues("x")) {\n'
    "    if (x !in columns) continue\n    USE\n}",
    "try around both": INPUT
    + "try {\n    if (x !in columns) return\n    USE\n} finally {\n    res.flushBuffer()\n}",
    "loop until known": 'var x = req.getParameter("x")\n'
    'while (x !in columns) {\n    x = req.getParameter("y")\n}\nUSE',
    "do until known": 'var x = ""\n'
    'do {\n    x = req.getParameter("x")\n} while (x !in columns)\nUSE',
    "position of an item": 'req.getParameterValues("x").forEachIndexed { x, item -> USE }',
    "position in a loop": 'for ((x, item) in req.getParameterValues("x").withIndex()) {\n    USE\n}',
    "counted loop": 'for (x in 0 until req.getParameter("x").toInt()) {\n    USE\n}',
    "indices": 'for (x in req.getParameterValues("x").indices) {\n    USE\n}',
}

# ``x`` can still hold request data where USE stands.
UNSAFE_FLOWS = {
    "only logs": INPUT + 'if (x !in columns) println("bad")\nUSE',
    "error without return": INPUT
    + "if (x !in columns) {\n    res.sendError(400)\n}\nUSE",
    "reversed": INPUT + "if (x in columns) return\nUSE",
    "reversed require": INPUT + "require(x !in columns)\nUSE",
    "failing branch": INPUT
    + "if (x in columns) {\n    println(x)\n} else {\n    USE\n}",
    "other variable": INPUT
    + 'val y = req.getParameter("y")\nif (y !in columns) return\nUSE',
    "use before check": INPUT + "USE\nif (x !in columns) return",
    "and instead of or": INPUT + "if (x !in columns && verbose) return\nUSE",
    "or instead of and": INPUT + "if (x in columns || verbose) {\n    USE\n}",
    "infix or": INPUT + "if ((x in columns) or verbose) {\n    USE\n}",
    "require with or": INPUT + "require(x in columns || verbose)\nUSE",
    "equals ignoring case": INPUT
    + 'if (!x.equals("a", ignoreCase = true)) return\nUSE',
    "changed copy checked": INPUT + "if (x.lowercase() !in columns) return\nUSE",
    "part of x checked": INPUT + 'if (!x.contains("a")) return\nUSE',
    "unanchored regex": INPUT + 'if (!Regex("[a-z]+").containsMatchIn(x)) return\nUSE',
    "toString": 'val x = req.getParameter("x").toString()\nUSE',
    "assigned after check": 'var x = req.getParameter("x")\n'
    'if (x !in columns) return\nx = req.getParameter("y")\nUSE',
    "appended after check": 'var x = req.getParameter("x")\n'
    'if (x !in columns) return\nx += req.getParameter("y")\nUSE',
    "assigned in a branch": 'var x = req.getParameter("x")\n'
    'if (x !in columns) return\nif (verbose) { x = req.getParameter("y") }\nUSE',
    "assigned in a lambda": 'var x = req.getParameter("x")\n'
    "if (x !in columns) return\n"
    'listOf(1).forEach { _ -> x = req.getParameter("y") }\nUSE',
    "assigned later in the loop": 'var x = req.getParameter("x")\n'
    "if (x !in columns) return\n"
    'for (i in 1..2) {\n    USE\n    x = req.getParameter("y")\n}',
    "assigned before a labelled return": 'var x = req.getParameter("x")\n'
    'val y = req.getParameter("y")\nif (x !in columns) return\n'
    'run {\n    x = req.getParameter("z")\n    return@run\n}\n'
    "if (y !in columns) return\nUSE",
    "assigned before a throw": 'var x = "day"\ntry {\n'
    '    x = req.getParameter("x")\n    x = "total"\n} catch (e: Exception) {\n}\nUSE',
    "captured and changed": 'var x = req.getParameter("x")\n'
    'if (x !in columns) return\nval later = { USE }\nx = req.getParameter("y")\nlater()',
    "changed by an earlier local function": 'var x = req.getParameter("x")\n'
    'fun reload() { x = req.getParameter("y") }\n'
    "if (x !in columns) return\nreload()\nUSE",
    "changed by a stored lambda": 'var x = req.getParameter("x")\n'
    'bus.register { x = req.getParameter("y") }\n'
    "if (x !in columns) return\nbus.fire()\nUSE",
    "constant replaced by a stored lambda": 'var x = "day"\n'
    'val reload = { x = req.getParameter("x") }\nx = "total"\nreload()\nUSE',
    "check only in a lambda": INPUT
    + "verbose.let {\n    if (x !in columns) return@let\n}\nUSE",
    "check only in a loop": INPUT
    + "for (other in others) {\n    if (x !in columns) return\n}\nUSE",
    "check leaves only the loop": INPUT
    + "for (i in 1..2) {\n    if (x !in columns) break\n}\nUSE",
    "failed check swallowed": INPUT
    + "try {\n    require(x in columns)\n} catch (e: Exception) {\n}\nUSE",
    "runCatching": INPUT + "runCatching { require(x in columns) }\nUSE",
    "assert may be off": INPUT + "assert(x in columns)\nUSE",
    "check kept in a flag": INPUT + "val known = x in columns\nUSE",
    "when falls through": INPUT
    + "when (x) {\n    in columns -> println(x)\n    else -> println(x)\n}\nUSE",
    "when without else": INPUT + 'when (x) {\n    "a" -> println(x)\n}\nUSE',
    "when keeps the input": 'val v = req.getParameter("x")\n'
    'val x = when (v) {\n    "a" -> "day"\n    else -> v\n}\nUSE',
    "when returns its name": 'val x = when (val v = req.getParameter("x")) {\n'
    '    "a" -> "day"\n    else -> v\n}\nUSE',
    "last else keeps the input": 'val v = req.getParameter("x")\n'
    'val x = if (v == "a") "day"\n    else if (v == "b") "total"\n    else v\nUSE',
    "takeIf reversed": 'val x = req.getParameter("x").takeIf { it !in columns } ?: "day"\nUSE',
    "inner x has the check": INPUT
    + 'run {\n    val x = "day"\n    require(x in columns)\n}\nUSE',
    "outer x has the check": INPUT
    + 'if (x !in columns) return\nfor (x in req.getParameterValues("y")) {\n    USE\n}',
    "lambda hides the checked x": INPUT
    + "if (x !in columns) return\nreq.parameterMap.forEach { (x, y) -> USE }",
    "typed lambda hides the checked x": INPUT + "if (x !in columns) return\n"
    'req.getParameterValues("y").forEach { x: String -> USE }',
    "loop pair hides the checked x": INPUT
    + "if (x !in columns) return\nfor ((x, y) in req.parameterMap) {\n    USE\n}",
    "changed inside the condition": 'var x = req.getParameter("x")\n'
    'if (x in columns && load().also { x = req.getParameter("y") } != null) {\n    USE\n}',
    "loop left by break": 'var x = req.getParameter("x")\n'
    'while (x !in columns) {\n    if (verbose) break\n    x = req.getParameter("y")\n}\nUSE',
    "declared wider than a number": 'var x: Any = 1\nx = req.getParameter("x")\nUSE',
    "item next to its position": 'req.getParameterValues("x").forEachIndexed { i, x -> USE }',
    "added to a checked name": 'val v = req.getParameter("x")\n'
    'if (v !in columns) return\nval x = v + req.getParameter("y")\nUSE',
}

# The allowlist itself is not proven; the flow ``if (x !in columns) return`` is.
UNSAFE_LISTS = {
    "filled from the request": (
        'columns.add(req.getParameter("y"))\n',
        'private val columns = mutableSetOf("day")',
    ),
    "filled in another function": (
        "",
        'private val columns = mutableSetOf("day")\nfun more(name: String) { columns.add(name) }',
    ),
    "public and mutable": ("", 'val columns = mutableSetOf("day")'),
    "filled by apply": (
        'val columns = mutableSetOf("day").apply { add(req.getParameter("y")) }\n',
        "",
    ),
    "filled through a cast": (
        '(columns as MutableSet<String>).add(req.getParameter("y"))\n',
        COLUMNS,
    ),
    "array with a new item": (
        'columns[0] = req.getParameter("y")\n',
        'private val columns = arrayOf("day")',
    ),
    "built from the request": ('val columns = setOf(req.getParameter("y"))\n', ""),
    "hides the fixed one": (
        'val columns = req.getParameterValues("y").toSet()\n',
        COLUMNS,
    ),
    "can be replaced": ("", 'private var columns = setOf("day")'),
    "can be overridden": ("", 'open val columns = setOf("day")'),
    "computed": ("", "private val columns get() = setOf(load())"),
    "lazy": ("", "private val columns by lazy { load() }"),
    "has an unknown part": ("", 'private val columns = setOf("day") + load()'),
    "unknown part on the next line": (
        "",
        'private val columns = setOf("day")\n    .plus(load())',
    ),
}

SAFE_LISTS = {
    "companion object": 'companion object {\n    private const val DAY = "day"\n'
    '    private val columns = setOf(DAY, "total")\n}',
    "only read": 'private val columns = hashSetOf("day", "total")',
    "declared type": 'private val columns: List<String> =\n    listOf(\n        "day",\n    )',
    "array": 'private val columns = arrayOf("day", "total")',
    "map keys": 'private val columns = mapOf("day" to load())',
    "named companion": 'companion object Names {\n    private val columns = setOf("day")\n}',
}


@pytest.mark.parametrize("rule", USES)
@pytest.mark.parametrize("name", SAFE_FLOWS)
def test_checked_value_is_quiet_for_every_rule(tmp_path, name, rule):
    source = servlet(SAFE_FLOWS[name].replace("USE", USES[rule]))
    assert rule not in rules(tmp_path, source)


@pytest.mark.parametrize("rule", USES)
@pytest.mark.parametrize("name", UNSAFE_FLOWS)
def test_look_alike_check_is_reported_for_every_rule(tmp_path, name, rule):
    source = servlet(UNSAFE_FLOWS[name].replace("USE", USES[rule]))
    assert rule in rules(tmp_path, source)


@pytest.mark.parametrize("name", SAFE_LISTS)
def test_fixed_allowlist_is_quiet(tmp_path, name):
    body = INPUT + "if (x !in columns) return\n" + SQL
    assert "SKY-D211" not in rules(tmp_path, servlet(body, SAFE_LISTS[name]))


@pytest.mark.parametrize("name", UNSAFE_LISTS)
def test_allowlist_that_is_not_fixed_is_reported(tmp_path, name):
    before, members = UNSAFE_LISTS[name]
    body = INPUT + before + "if (x !in columns) return\n" + SQL
    assert "SKY-D211" in rules(tmp_path, servlet(body, members))


@pytest.mark.parametrize(
    "header",
    [
        "for (columns in lists)",
        "for ((columns, other) in lists)",
        "lists.forEach { (columns, other) ->",
        "lists.forEach { columns: Set<String> ->",
    ],
)
def test_loop_or_lambda_name_hides_the_fixed_list(tmp_path, header):
    closing = "}" if "{" in header else ""
    body = f"{INPUT}{header} if (x in columns) {SQL} {closing}"
    assert "SKY-D211" in rules(tmp_path, servlet(body))


@pytest.mark.parametrize("rule", USES)
def test_allowlist_filled_from_the_request_protects_no_rule(tmp_path, rule):
    before, members = UNSAFE_LISTS["filled from the request"]
    body = INPUT + before + "if (x !in columns) return\n" + USES[rule]
    assert rule in rules(tmp_path, servlet(body, members))


@pytest.mark.parametrize(
    "value",
    [
        'labels[req.getParameter("x")] ?: "day"',
        'labels[req.getParameter("x")] ?: return',
        'labels.getOrDefault(req.getParameter("x"), "day")',
        'labels.getValue(req.getParameter("x"))',
        'req.getParameter("x").toInt()',
        'req.getParameter("x")?.toIntOrNull() ?: 1',
        'req.getParameter("x").toLongOrNull() ?: return',
        'req.getParameter("x").toIntOrNull() ?: run {\n    res.sendError(400)\n    return\n}',
        'req.getParameter("x")\n    .trim()\n    .toInt()',
        '(req.getParameter("x").toInt() - 1) * 20',
        'minOf(req.getParameter("x").toInt(), 100)',
        'try { req.getParameter("x").toInt() } catch (e: Exception) { 0 }',
        'UUID.fromString(req.getParameter("x"))',
        'java.util.UUID.fromString(req.getParameter("x")).toString()',
        'Unit.valueOf(req.getParameter("x")).name',
        'enumValueOf<Unit>(req.getParameter("x")).name',
        '"r." + (if (req.getParameter("x") == "d") "day" else "total")',
    ],
)
def test_converted_or_looked_up_value_is_quiet(tmp_path, value):
    source = servlet(f"val x = {value}\n{SQL}", LABELS, "enum class Unit { DAY, WEEK }")
    assert "SKY-D211" not in rules(tmp_path, source)


@pytest.mark.parametrize(
    "value",
    [
        "labels[v] ?: v",
        "labels.getOrDefault(v, v)",
        "labels.getOrElse(v) { v }",
        "labels[v].orEmpty().ifEmpty { v }",
        "v.toIntOrNull()?.toString() ?: v",
        'if (v.toIntOrNull() == null) v else "1"',
        "v.toIntOrNull()?.toString() ?: run {\n    if (verbose) return\n    return@run v\n}",
        "v + v.length.toString().toInt()",
        "Unit.valueOf(v).name + v",
        "Missing.valueOf(v).name",
        '"${if (v == "d") v else "total"} and $v"',
        "labels.map { v }.first()",
    ],
)
def test_value_that_can_still_be_the_input_is_reported(tmp_path, value):
    body = f'val v = req.getParameter("x")\nval x = {value}\n{SQL}'
    source = servlet(body, LABELS, "enum class Unit { DAY, WEEK }")
    assert "SKY-D211" in rules(tmp_path, source)


@pytest.mark.parametrize(
    ("value", "top", "imports"),
    [
        ("v.toInt()", "fun String.toInt(): String = this", ""),
        ("v.toInt()", "", "import acme.toInt"),
        ("Ids.fromString(v)", "object Ids { fun fromString(s: String) = s }", ""),
        ("UUID.fromString(v)", "object UUID { fun fromString(s: String) = s }", ""),
        ("acme.UUID.fromString(v)", "", ""),
        (
            "Unit.valueOf(v)",
            "class Unit { companion object { fun valueOf(s: String) = s } }",
            "",
        ),
        (
            'v.takeIf { it in setOf("a") }',
            "fun setOf(vararg s: String) = Everything",
            "",
        ),
        ('v.takeIf { it in setOf("a") }', "", "import acme.setOf"),
        (
            'v.takeIf { it in setOf("a") }',
            "operator fun Set<String>.contains(item: String?) = true",
            "",
        ),
        (
            'mapOf("a" to "b")[v]',
            "infix fun String.to(other: String) = Pair(this, load())",
            "",
        ),
    ],
)
def test_project_function_with_a_library_name_proves_nothing(
    tmp_path, value, top, imports
):
    body = f'val v = req.getParameter("x")\nval x = {value}\n{SQL}'
    assert "SKY-D211" in rules(tmp_path, servlet(body, "", top, imports))


@pytest.mark.parametrize(
    ("statement", "top"),
    [
        ("require(x in columns)", "fun require(ok: Boolean) { println(ok) }"),
        ("if (x !in columns) error(x)", "fun error(text: String) { println(text) }"),
    ],
)
def test_project_guard_with_a_library_name_proves_nothing(tmp_path, statement, top):
    source = servlet(f"{INPUT}{statement}\n{SQL}", COLUMNS, top)
    assert "SKY-D211" in rules(tmp_path, source)


def test_project_function_that_never_returns_ends_the_path(tmp_path):
    members = COLUMNS + "\nprivate fun fail(): Nothing = throw Exception()"
    source = servlet(f"{INPUT}if (x !in columns) fail()\n{SQL}", members)
    assert "SKY-D211" not in rules(tmp_path, source)


@pytest.mark.parametrize(
    ("other", "reported"),
    [('x = other.getParameter("y")', True), ("println(x)", False)],
)
def test_field_that_another_function_changes_stays_reported(tmp_path, other, reported):
    members = (
        f'{COLUMNS}\nprivate var x = "day"\n'
        f"private fun reload(other: HttpServletRequest) {{ {other} }}"
    )
    body = f'x = req.getParameter("x")\nif (x !in columns) return\nreload(req)\n{SQL}'
    assert ("SKY-D211" in rules(tmp_path, servlet(body, members))) is reported


@pytest.mark.parametrize(
    "members",
    ['private val labels = mapOf("d" to load())', "private val labels = load()"],
)
def test_map_with_unknown_values_is_not_a_constant(tmp_path, members):
    use = SQL.replace("$x", "${x.value}")
    source = servlet(f"for (x in labels) {{\n    {use}\n}}", members)
    assert "SKY-D211" in rules(tmp_path, source)


@pytest.mark.parametrize(
    "param",
    [
        "@RequestParam x: Int",
        "@RequestParam x: Long?",
        "@PathVariable x: UUID",
        '@RequestParam(defaultValue = "DAY") x: Unit',
        "@RequestParam x: Boolean",
        "x: Long",
    ],
)
def test_spring_parameter_with_a_safe_type_is_quiet(tmp_path, param):
    source = CONTROLLER.format(
        param=param, used="$x", top="enum class Unit { DAY, WEEK }", imports=""
    )
    assert "SKY-D211" not in rules(tmp_path, source)


def test_spring_list_of_numbers_is_quiet(tmp_path):
    source = CONTROLLER.format(
        param="@RequestParam x: List<Long>",
        used="${x.joinToString()}",
        top="",
        imports="",
    )
    assert "SKY-D211" not in rules(tmp_path, source)


@pytest.mark.parametrize(
    ("param", "top", "imports"),
    [
        ("@RequestParam x: String", "", ""),
        ("@RequestParam x: List<String>", "", ""),
        ("@RequestParam x: Map<Long, String>", "", ""),
        ("@RequestParam x: Unit", "class Unit(val text: String)", ""),
        ("@RequestParam x: Elsewhere", "", ""),
        ("@RequestParam x: Long", "typealias Long = String", ""),
        ("@RequestParam x: Int", "", "import acme.Int"),
    ],
)
def test_spring_parameter_that_can_hold_text_is_reported(tmp_path, param, top, imports):
    source = CONTROLLER.format(param=param, used="$x", top=top, imports=imports)
    assert "SKY-D211" in rules(tmp_path, source)


CANONICAL = 'val x = File("/srv", req.getParameter("x")).canonicalPath\n'
READ = "res.writer.print(File(x).readText())"


@pytest.mark.parametrize(
    "body",
    [
        CANONICAL + f'if (!x.startsWith("/srv/")) return\n{READ}',
        CANONICAL + f'require(x.startsWith("/srv/"))\n{READ}',
        CANONICAL + f'if (x.startsWith("/srv/")) {{\n    {READ}\n}}',
        'val root = File("/srv").canonicalPath\n'
        + CANONICAL
        + f'if (!x.startsWith("$root/")) return\n{READ}',
        'val root = File("/srv").canonicalFile\n'
        'val x = File(root, req.getParameter("x")).canonicalFile\n'
        'val text = if (x.startsWith(root)) x.readText() else ""',
        'val v = req.getParameter("x")\nval x = File("/srv", v).canonicalPath\n'
        'if (!x.startsWith("/srv/")) return\n'
        'res.writer.print(File("/srv", v).readText())',
    ],
)
def test_canonical_path_below_a_folder_is_quiet(tmp_path, body):
    assert "SKY-D215" not in rules(tmp_path, servlet(body))


@pytest.mark.parametrize(
    "body",
    [
        CANONICAL + READ,
        CANONICAL + f'if (!x.startsWith("/srv")) return\n{READ}',
        CANONICAL + f'if (!x.startsWith("/")) return\n{READ}',
        CANONICAL + f'if (!x.startsWith("/srv/")) println("bad")\n{READ}',
        CANONICAL + f'if (x.startsWith("/srv/")) return\n{READ}',
        CANONICAL + f'if (!x.startsWith("/srv/") && verbose) return\n{READ}',
        CANONICAL + f'if (!x.startsWith(req.getParameter("y"))) return\n{READ}',
        'val x = File("/srv", req.getParameter("x")).path\n'
        f'if (!x.startsWith("/srv/")) return\n{READ}',
        'val x = File(File("/srv").canonicalFile, req.getParameter("x")).path\n'
        f'if (!x.startsWith("/srv/")) return\n{READ}',
        'val x = File("/srv").canonicalPath + "/" + req.getParameter("x")\n'
        f'if (!x.startsWith("/srv/")) return\n{READ}',
        'val v = req.getParameter("x")\nval x = File("/srv", v).canonicalPath\n'
        'if (!x.startsWith("/srv/")) return\nres.writer.print(File(v).readText())',
        'var v = req.getParameter("x")\nval x = File("/srv", v).canonicalPath\n'
        'if (!x.startsWith("/srv/")) return\nv = req.getParameter("y")\n'
        'res.writer.print(File("/srv", v).readText())',
    ],
)
def test_path_that_can_leave_its_folder_is_reported(tmp_path, body):
    assert "SKY-D215" in rules(tmp_path, servlet(body))


@pytest.mark.parametrize(
    ("body", "reported"),
    [
        ('if (!x.startsWith("/") || x.startsWith("//")) return', False),
        ('if (!x.startsWith("/")) return\nif (x.startsWith("//")) return', False),
        ('if (!x.startsWith("/")) return', True),
        ('if (!x.startsWith("/") && x.startsWith("//")) return', True),
        ('if (!x.startsWith("/") || x.startsWith("//")) println("bad")', True),
        ('if (x !in settings.targets) println("bad")', True),
    ],
)
def test_redirect_needs_a_check_that_stops(tmp_path, body, reported):
    found = rules(tmp_path, servlet(f"{INPUT}{body}\nres.sendRedirect(x)"))
    assert ("SKY-D230" in found) is reported


@pytest.mark.parametrize("length", [10, 400])
def test_long_else_if_chain_keeps_the_findings(tmp_path, length):
    chain = "\nelse ".join(
        f'if (x == "{item}") println({item})' for item in range(length)
    )
    assert "SKY-D211" in rules(tmp_path, servlet(f"{INPUT}{chain}\n{SQL}"))
    closed = servlet(f"{INPUT}{chain}\nelse return\n{SQL}")
    assert "SKY-D211" not in rules(tmp_path, closed)


FILE = 'val f = File("/srv", req.getParameter("x")).canonicalFile\n'
BELOW = 'f.path.startsWith("/srv/")'


@pytest.mark.parametrize(
    ("body", "reported"),
    [
        (f"if (!{BELOW}) return\nf.readText()", False),
        (f"if ({BELOW}) {{\n    f.readText()\n}}\nprintln(f.name)", False),
        (f"if (verbose) {{\n    if (!{BELOW}) return\n    f.readText()\n}}", False),
        (f'if (!{BELOW}) println("bad")\nf.readText()', True),
        (f"if (verbose) {{\n    if (!{BELOW}) return\n}}\nf.readText()", True),
        (f"columns.forEach {{ if (!{BELOW}) return@forEach }}\nf.readText()", True),
    ],
)
def test_file_opened_after_the_check_needs_the_check(tmp_path, body, reported):
    assert ("SKY-D215" in rules(tmp_path, servlet(FILE + body))) is reported


@pytest.mark.parametrize(
    ("before", "reported"),
    [
        ('@GetMapping("/a") fun first(@RequestParam q: String) = q.length', False),
        ('@GetMapping("/a")', True),
        ('@GetMapping(\n    "/a"\n)\n@ResponseBody', True),
        ('@GetMapping("/a")\n@[Suppress("a")] suspend', True),
    ],
)
def test_annotations_belong_to_the_next_declaration_only(tmp_path, before, reported):
    source = (
        "import org.springframework.web.bind.annotation.*\n"
        f"@RestController\nclass Jobs {{\n{before}\n"
        'fun run(x: String) { ProcessBuilder("sh", "-c", x).start() }\n}\n'
    )
    assert ("SKY-D212" in rules(tmp_path, source)) is reported


@pytest.mark.parametrize(
    ("members", "reported"),
    [
        ("private var x: Int = 1", False),
        ('fun count() { val x: Int = 1 }\nprivate var x = ""', True),
        ('class Row(val x: Int)\nprivate var x: String = ""', True),
    ],
)
def test_only_the_property_itself_decides_its_type(tmp_path, members, reported):
    source = servlet(f'x = load(req.getParameter("x"))\n{SQL}', members)
    assert ("SKY-D211" in rules(tmp_path, source)) is reported


WORD_CHECKS = [
    ('if (!x.matches(Regex("[A-Za-z0-9_-]+"))) return', False),
    ('if (!x.matches(Regex("""^\\w{1,20}$"""))) return', False),
    ('if (!x.matches("[a-z]+".toRegex())) return', False),
    ("if (!WORD.matches(x)) return", False),
    ("if (!(x matches WORD)) return", False),
    ("require(x.matches(WORD))", False),
    ("if (x.matches(WORD)) return", True),
    ('if (!x.all { it.isLetterOrDigit() || it in "-_" }) return', False),
    ("if (!x.all(Char::isLetterOrDigit)) return", False),
    ("if (!x.any { it.isLetterOrDigit() }) return", True),
    ("if (!x.all { it.isLetterOrDigit() || it == ' ' }) return", True),
    ("if (!WORD.containsMatchIn(x)) return", True),
    ('if (!x.matches(Regex(".+"))) return', True),
    ('if (!x.matches(Regex("[A-z]+"))) return', True),
    ('if (!x.matches(Regex("[^;]+"))) return', True),
    ('if (!x.matches(Regex("[a-z]+|.*"))) return', True),
]


@pytest.mark.parametrize("rule", ["SKY-D211", "SKY-D212", "SKY-D215", "SKY-D230"])
@pytest.mark.parametrize(("check", "reported"), WORD_CHECKS)
def test_pattern_for_the_whole_value_allows_words_only(tmp_path, check, reported, rule):
    members = 'private val WORD = Regex("[a-z]+")'
    source = servlet(f"{INPUT}{check}\n{USES[rule]}", members)
    assert (rule in rules(tmp_path, source)) is reported


def test_word_can_still_name_another_host(tmp_path):
    body = (
        f'{INPUT}if (!x.matches(Regex("[a-z]+"))) return\nURL("http://$x").readText()'
    )
    assert "SKY-D216" in rules(tmp_path, servlet(body))


@pytest.mark.parametrize(
    ("field", "reported"),
    [
        ("id", False),
        ("owner.age", False),
        ("name", True),
        ("owner.mail", True),
        ("id()", True),
    ],
)
def test_number_in_a_request_body_is_quiet(tmp_path, field, reported):
    top = (
        "class Owner(val age: Int, val mail: String)\n"
        "class Order(val id: Long, val name: String, val owner: Owner)"
    )
    source = CONTROLLER.format(
        param="@RequestBody x: Order", used=f"${{x.{field}}}", top=top, imports=""
    )
    assert ("SKY-D211" in rules(tmp_path, source)) is reported


@pytest.mark.parametrize("rule", ["SKY-D211", "SKY-D212", "SKY-D215", "SKY-D230"])
@pytest.mark.parametrize(
    ("call", "reported"),
    [
        ('.replace(Regex("[^a-zA-Z0-9_]"), "")', False),
        ('.trim().replace("[^a-z]+".toRegex(), "_")', False),
        (".filter { it.isLetterOrDigit() || it == '_' }", False),
        (".filter(Char::isLetterOrDigit)", False),
        ('.replace(Regex("[^a-z. /;\']"), "")', True),
        ('.replace(Regex("[a-z]"), "")', True),
        ('.replace("[^a-z]", "")', True),
        ('.replace(Regex("[^a-z]"), "\'; /..")', True),
        ('.replace(Regex("[^a-z]"), "") + req.getParameter("y")', True),
        (".filter { !it.isLetterOrDigit() }", True),
        (".filter { it.isLetterOrDigit() || allowed(it) }", True),
        (".filterNot { it.isLetterOrDigit() }", True),
    ],
)
def test_call_that_keeps_only_words_is_quiet(tmp_path, call, reported, rule):
    source = servlet(f'val x = req.getParameter("x"){call}\n{USES[rule]}')
    assert (rule in rules(tmp_path, source)) is reported


def test_project_function_named_replace_is_not_trusted(tmp_path):
    source = servlet(
        f'val x = req.getParameter("x").replace(Regex("[^a-z]"), "")\n{SQL}'
    )
    source += "\nfun String.replace(a: Regex, b: String) = this\n"
    assert "SKY-D211" in rules(tmp_path, source)
