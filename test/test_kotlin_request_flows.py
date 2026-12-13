"""Request data that reaches a dangerous call in another Kotlin function or file."""

from __future__ import annotations

import textwrap

import pytest

from skylos.visitors.languages.kotlin.request_flows import kotlin_request_flows

CONTROLLER = """\
package app.web

import app.core.*
import org.springframework.web.bind.annotation.*

@RestController
class ReportController(private val reports: Reports) {{
    @GetMapping("/report")
    fun report(@RequestParam q: String, @RequestBody order: Order): Any {{
{body}
        return "done"
    }}
}}
"""
CORE = """\
package app.core

import java.io.File
import java.net.URL
import java.sql.Connection

data class Order(val id: Long, val name: String)

{core}
"""
SINKS = {
    "SKY-D211": "db.createStatement().executeQuery(\"SELECT * FROM t WHERE n = '$v'\")",
    "SKY-D212": 'ProcessBuilder("sh", "-c", "ping $v").start()',
    "SKY-D215": 'File("/data/$v").readText()',
    "SKY-D216": 'URL("http://$v").readText()',
}
RUN = SINKS["SKY-D212"]


def flows(body: str, core: str, **others: str) -> set[tuple[str, str]]:
    files = {
        "ReportController.kt": CONTROLLER.format(body=textwrap.indent(body, " " * 8)),
        "Core.kt": CORE.format(core=core),
        **{f"{name}.kt": text for name, text in others.items()},
    }
    return {
        (row["rule_id"], row["file"]) for row in kotlin_request_flows(files, files.get)
    }


def reports(method: str) -> str:
    return f"class Reports(private val db: Connection) {{\n    {method}\n}}"


@pytest.mark.parametrize("rule", SINKS)
def test_dangerous_call_in_another_file_is_reported_there(rule):
    core = reports(f"fun run(v: String) {{ {SINKS[rule]} }}")
    assert flows("reports.run(q)", core) == {(rule, "Core.kt")}


@pytest.mark.parametrize("rule", SINKS)
def test_number_passed_to_another_file_is_quiet(rule):
    core = reports(f"fun run(v: Int) {{ {SINKS[rule]} }}")
    assert flows("reports.run(q.toInt())", core) == set()


REACHED = {
    "named argument": (
        "reports.run(1, v = q)",
        f'fun run(n: Int, v: String = "a") {{ {RUN} }}',
    ),
    "two steps": (
        "reports.first(q)",
        f"fun first(name: String) = run(name.trim())\n    private fun run(v: String) {{ {RUN} }}",
    ),
    "template argument": ('reports.run("a $q")', f"fun run(v: String) {{ {RUN} }}"),
    "field of the body": ("reports.run(order.name)", f"fun run(v: String) {{ {RUN} }}"),
    "whole body": (
        "reports.run(order)",
        'fun run(v: Order) { ProcessBuilder("sh", "-c", v.name).start() }',
    ),
    "checked after use": (
        "reports.run(q)",
        f'fun run(v: String) {{ {RUN}; require(v in setOf("a")) }}',
    ),
    "in a lambda": ("q.let { reports.run(it) }", f"fun run(v: String) {{ {RUN} }}"),
    "overload for text": (
        "reports.run(q)",
        f"fun run(v: Long) {{ println(v) }}\n    fun run(v: String) {{ {RUN} }}",
    ),
    "required and own property": (
        "this.reports.run(q)\nreports!!.run(q)",
        f"fun run(v: String) {{ {RUN} }}",
    ),
    "failed the project check": (
        "if (isSafe(q)) return 1\nreports.run(q)",
        f"fun isSafe(v: String) = v.length < 9\n    fun run(v: String) {{ {RUN} }}",
    ),
    "check without a return": (
        'if (!isSafe(q)) println("bad")\nreports.run(q)',
        f"fun isSafe(v: String) = v.length < 9\n    fun run(v: String) {{ {RUN} }}",
    ),
    "library question": (
        "if (q.isBlank()) return 1\nreports.run(q)",
        f"fun run(v: String) {{ {RUN} }}",
    ),
    "null check": (
        "requireNotNull(q)\nreports.run(q)",
        f"fun run(v: String) {{ {RUN} }}",
    ),
    "other value checked": (
        "validate(order)\nreports.run(q)",
        f"fun run(v: String) {{ {RUN} }}",
    ),
    "many arguments": (
        'reports.run("a", q)',
        'fun run(vararg v: String) { ProcessBuilder("sh", "-c", v[1]).start() }',
    ),
}

NOT_REACHED = {
    "checked by the caller": (
        'if (q !in setOf("a", "b")) return "no"\nreports.run(q)',
        f"fun run(v: String) {{ {RUN} }}",
    ),
    "checked by the called function": (
        "reports.run(q)",
        f'fun run(v: String) {{\n    if (v !in setOf("a", "b")) return\n    {RUN}\n}}',
    ),
    "other parameter is dangerous": (
        'reports.run("ls", q)',
        f"fun run(v: String, log: String) {{ println(log); {RUN} }}",
    ),
    "replaced before use": (
        "reports.run(q)",
        f'fun run(name: String) {{ println(name); val v = "a"; {RUN} }}',
    ),
    "result of a lookup": (
        "reports.run(reports.find(q))",
        f'fun find(id: String): String = "a"\n    fun run(v: String) {{ {RUN} }}',
    ),
    "result of a lookup kept in a name": (
        "val found = reports.find(q)\nreports.run(found)",
        f'fun find(id: String): String = "a"\n    fun run(v: String) {{ {RUN} }}',
    ),
    "number in the body": ("reports.run(order.id)", f"fun run(v: Any) {{ {RUN} }}"),
    "overload for numbers": (
        "reports.run(q.toLong())",
        f"fun run(v: Long) {{ println(v) }}\n    fun run(v: String) {{ {RUN} }}",
    ),
    "other method": (
        "reports.log(q)",
        f"fun log(v: String) {{ println(v) }}\n    fun run(v: String) {{ {RUN} }}",
    ),
    "wrong number of arguments": (
        "reports.run(q, q)",
        f"fun run(v: String) {{ {RUN} }}",
    ),
    "private method": ("reports.run(q)", f"private fun run(v: String) {{ {RUN} }}"),
    "checked by a project function": (
        "if (!isSafe(q)) return 1\nreports.run(q)",
        f"fun isSafe(v: String) = v.length < 9\n    fun run(v: String) {{ {RUN} }}",
    ),
    "refused by a project function": (
        "if (reports.isBadName(q)) throw Error()\nreports.run(q)",
        f"fun isBadName(v: String) = v == ban\n    fun run(v: String) {{ {RUN} }}",
    ),
    "checking call": (
        "validator.validate(q)\nreports.run(q)",
        f"fun run(v: String) {{ {RUN} }}",
    ),
    "checking call in the called function": (
        "reports.run(q)",
        f"fun run(v: String) {{\n    checkName(v)\n    {RUN}\n}}",
    ),
    "list that is set elsewhere": (
        "if (q !in settings.allowed) return 1\nreports.run(q)",
        f"fun run(v: String) {{ {RUN} }}",
    ),
    "argument of a fixed program": (
        "reports.run(q)",
        'fun run(v: String) { ProcessBuilder("ping", "-c", "1", v).start() }',
    ),
    "length of the text": ("reports.run(q.length)", f"fun run(v: Any) {{ {RUN} }}"),
    "method of a lent receiver": (
        "with(helper) { ping(q) }",
        f"fun run() {{ }}\n}}\nfun ping(v: String) {{\n{RUN}\n",
    ),
    "calls itself": ("reports.run(q)", "fun run(v: String) { run(v) }"),
}


@pytest.mark.parametrize("name", REACHED)
def test_passed_request_data_is_followed(name):
    body, method = REACHED[name]
    assert ("SKY-D212", "Core.kt") in flows(body, reports(method))


@pytest.mark.parametrize("name", NOT_REACHED)
def test_value_that_is_not_request_data_is_quiet(name):
    body, method = NOT_REACHED[name]
    assert flows(body, reports(method)) == set()


SINK_FUN = f"fun run(v: String) {{ {RUN} }}"


@pytest.mark.parametrize(
    ("body", "core", "reported"),
    [
        (
            "reports.run(q)",
            f"interface Reports {{ fun run(v: String) }}\nclass Disk : Reports {{ override {SINK_FUN} }}",
            True,
        ),
        (
            "reports.run(q)",
            f"interface Reports {{ fun run(v: String) }}\nclass Disk : Reports {{ override {SINK_FUN} }}\n"
            "class Memory : Reports { override fun run(v: String) { println(v) } }",
            False,
        ),
        (
            "reports.run(q)",
            f"open class Base {{ {SINK_FUN} }}\nclass Reports(a: Int) : Base()",
            True,
        ),
        ("Shell.run(q)", f"object Shell {{ {SINK_FUN} }}", True),
        ("Shell.run(q)", f"class Shell {{ companion object {{ {SINK_FUN} }} }}", True),
        ("run(q)", SINK_FUN, True),
        ("run(q)", f"private {SINK_FUN}", False),
        ("val run = { v: String -> println(v) }\nrun(q)", SINK_FUN, False),
        (
            "reports.send(q)",
            f"class Reports\nfun Reports.send(v: String) {{ {RUN} }}",
            True,
        ),
        (
            "reports.send(q)",
            f"class Reports\nfun Order.send(v: String) {{ {RUN} }}",
            False,
        ),
        ("unknown.run(q)", f"class Reports {{ {SINK_FUN} }}", False),
        (
            "val reports = load()\nreports.run(q)",
            f"class Reports {{ {SINK_FUN} }}",
            False,
        ),
    ],
)
def test_call_is_resolved_by_its_receiver(body, core, reported):
    assert (("SKY-D212", "Core.kt") in flows(body, core)) is reported


@pytest.mark.parametrize(
    ("imported", "package", "reported"),
    [
        ("import app.jobs.run", "app.jobs", True),
        ("import app.jobs.run as start", "app.jobs", True),
        ("import app.jobs.*", "app.jobs", True),
        ("", "app.web", True),
        ("", "app.jobs", False),
        ("import other.jobs.run", "app.jobs", False),
    ],
)
def test_function_of_another_package_needs_its_import(imported, package, reported):
    name = "start" if " as " in imported else "run"
    web = (
        f"package app.web\n{imported}\nfun Route.jobs() {{\n"
        f'    get("/run") {{ {name}(call.parameters["v"]!!) }}\n}}\n'
    )
    files = {"Web.kt": web, "Jobs.kt": f"package {package}\n{SINK_FUN}\n"}
    found = kotlin_request_flows(files, files.get)
    assert bool(found) is reported


@pytest.mark.parametrize(("field", "reported"), [("id", False), ("name", True)])
def test_ktor_body_of_a_type_from_another_file(field, reported):
    web = (
        "package app.core\nfun Route.orders(reports: Reports) {\n"
        '    post("/o") {\n        val order = call.receive<Order>()\n'
        f"        reports.run(order.{field})\n    }}\n}}\n"
    )
    sink = SINK_FUN.replace("v: String", "v: Any")
    assert bool(flows("", reports(sink), Web=web)) is reported


def test_enum_of_another_file_is_quiet():
    assert flows("reports.run(kind)", reports(SINK_FUN)) == set()
    web = (
        "package app.core\nimport org.springframework.web.bind.annotation.*\n"
        "@RestController\nclass Web(val reports: Reports) {\n"
        '    @GetMapping("/a")\n    fun a(@RequestParam kind: Kind) { reports.run(kind.name) }\n}\n'
    )
    kinds = "package app.core\nenum class Kind { A, B }\n"
    assert not {row for row in flows("", reports(SINK_FUN), Web=web, Kind=kinds)}
    text = kinds.replace("enum class Kind { A, B }", "class Kind(val name: String)")
    assert ("SKY-D212", "Core.kt") in flows("", reports(SINK_FUN), Web=web, Kind=text)


def test_message_names_the_entry_file_and_the_function():
    files = {
        "ReportController.kt": CONTROLLER.format(body="reports.run(q)"),
        "Core.kt": CORE.format(core=reports(SINK_FUN)),
    }
    (found,) = kotlin_request_flows(files, files.get)
    assert found["message"].endswith(
        "Request data from ReportController.kt reaches this line through run()."
    )


def test_file_built_by_the_caller_is_reported_once():
    core = reports("fun read(v: File) = java.io.FileInputStream(v)")
    assert flows('reports.read(java.io.File("/data", q))', core) == set()
