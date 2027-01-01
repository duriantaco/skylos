"""IPython looks display and completion methods up by name on the object."""

import json

import pytest

from skylos.analyzer import analyze

HOOKS = (
    "_ipython_display_",
    "_ipython_key_completions_",
    "_repr_html_",
    "_repr_javascript_",
    "_repr_jpeg_",
    "_repr_json_",
    "_repr_latex_",
    "_repr_markdown_",
    "_repr_mimebundle_",
    "_repr_pdf_",
    "_repr_png_",
    "_repr_pretty_",
    "_repr_svg_",
)


def _scan(tmp_path, source):
    (tmp_path / "report.py").write_text(source, encoding="utf-8")
    result = json.loads(
        analyze(str(tmp_path), conf=0, grep_verify=False, grep_cache=False)
    )
    assert not result["analysis_errors"]
    return result


def _unused(tmp_path, source, kind="unused_functions"):
    return {row["name"] for row in _scan(tmp_path, source)[kind]}


def _callbacks(result):
    return {
        entry["name"]
        for entry in result["analysis_summary"]["dead_code_liveness"]["rescued"]
        if entry["reason"] == "external_protocol"
    }


@pytest.mark.parametrize("hook", HOOKS)
def test_hook_and_its_helper_are_used(tmp_path, hook):
    signature = {
        "_repr_mimebundle_": "self, include=None, exclude=None",
        "_repr_pretty_": "self, printer, cycle",
    }.get(hook, "self")
    source = f"""
class Report:
    def {hook}({signature}):
        return self._body()

    def _body(self):
        return "body"

    def _repr_unknown_(self):
        return "body"


"""
    assert _unused(tmp_path, source + "print(Report())") == {
        f"Report.{hook}",
        "Report._body",
        "Report._repr_unknown_",
    }
    consumer = "from IPython.display import display as show\nshow(Report())"
    if hook == "_ipython_key_completions_":
        consumer = 'from IPython import start_ipython\nstart_ipython(user_ns={"obj": Report()})'
    result = _scan(tmp_path, source + consumer)
    assert _callbacks(result) == {f"report.Report.{hook}"}
    evidence = {
        row["qualified_name"]: row["classification"]
        for row in result["dead_code_evidence"]["symbols"]
    }
    assert evidence[f"report.Report.{hook}"] == "alive"
    assert evidence["report.Report._body"] == "alive"
    assert evidence["report.Report._repr_unknown_"] != "alive"
    if hook != "_ipython_key_completions_":
        assert {row["name"] for row in result["unused_functions"]} == {
            "Report._repr_unknown_"
        }


def test_hook_parameters_are_fixed_by_ipython(tmp_path):
    source = """
from IPython.display import display

class Report:
    def _repr_mimebundle_(self, include=None, exclude=None, obsolete=None):
        return {}

    def __str__(self):
        return self.title(1)

    def title(self, width):
        return "report"


display(Report())
"""
    assert _unused(tmp_path, source, "unused_parameters") == {"width", "obsolete"}


def test_hook_assigned_in_the_class_body_is_used(tmp_path):
    source = """
import IPython.display as ipd

class Report:
    _repr_pdf_ = 1

    def to_html(self):
        _repr_png_ = 1
        return "report"

    _repr_html_ = to_html


_repr_svg_ = 1
ipd.display(Report())
"""
    names = _unused(tmp_path, source, "unused_variables")
    assert {name.rsplit(".", 1)[-1] for name in names} == {
        "_repr_png_",
        "_repr_svg_",
        "_repr_pdf_",
    }


def test_same_name_outside_a_class_body_is_still_reported(tmp_path):
    source = """
def _repr_html_():
    return "module"


class Report:
    def build(self):
        def _repr_png_():
            return "nested"

        return "report"


print(Report().build())
"""
    names = _unused(tmp_path, source)
    assert {name.rsplit(".", 1)[-1] for name in names} == {"_repr_html_", "_repr_png_"}


def test_unused_class_with_a_hook_is_still_reported(tmp_path):
    source = """
class Report:
    def _repr_html_(self):
        return "report"
"""
    assert _unused(tmp_path, source, "unused_classes") == {"Report"}


def test_display_requires_a_callable_with_a_compatible_signature(tmp_path):
    result = _scan(
        tmp_path,
        """
from IPython.display import display

class Report:
    _repr_png_ = 1

    def _repr_html_(self, required):
        return self._helper()

    def _helper(self):
        return "unused"

    def _repr_pretty_(self):
        return "wrong signature"

    def _repr_mimebundle_(self, *, include=None):
        return {}

    def _repr_svg_(self):
        return "<svg/>"

display(Report())
""",
    )
    assert _callbacks(result) == {"report.Report._repr_svg_"}
    assert {row["name"] for row in result["unused_functions"]} == {
        "Report._repr_html_",
        "Report._helper",
        "Report._repr_pretty_",
        "Report._repr_mimebundle_",
    }
    assert {row["name"] for row in result["unused_variables"]} == {"_repr_png_"}
    assert {row["name"] for row in result["unused_parameters"]} == {
        "required",
        "include",
    }


def test_display_follows_an_imported_receiver_and_its_caller(tmp_path):
    (tmp_path / "models.py").write_text(
        """
class Report:
    def _repr_html_(self):
        return "table"
""",
        encoding="utf-8",
    )
    result = _scan(
        tmp_path,
        """
from IPython.display import display
from models import Report as Table

def show_table():
    table = Table()
    display(table)

show_table()
""",
    )
    assert _callbacks(result) == {"models.Report._repr_html_"}
    assert (
        "report.show_table"
        in result["definitions"]["models.Report._repr_html_"]["called_by"]
    )


def test_dead_caller_and_replaced_display_do_not_establish_callback(tmp_path):
    result = _scan(
        tmp_path,
        """
from IPython.display import display

class Report:
    def _repr_html_(self):
        return "table"

def retired():
    display(Report())

def show(display):
    display(Report())

show(print)
""",
    )
    assert not _callbacks(result)
    assert "retired" in {row["name"] for row in result["unused_functions"]}


def test_pretty_printer_only_calls_the_pretty_hook(tmp_path):
    result = _scan(
        tmp_path,
        """
from IPython.lib.pretty import pretty

class Report:
    def _repr_pretty_(self, p, cycle):
        p.text("table")

    def _repr_html_(self):
        return "table"

pretty(Report())
""",
    )
    assert _callbacks(result) == {"report.Report._repr_pretty_"}
    assert not result["unused_parameters"]


def test_optional_display_import_and_other_external_consumers(tmp_path):
    result = _scan(
        tmp_path,
        """
from another_library import consume

class Report:
    def _repr_html_(self):
        return "table"

    def render_text(self):
        return "text"

obj = Report()
try:
    from IPython.display import display
    display(obj)
except ImportError:
    print(obj)
consume(obj)
""",
    )
    assert _callbacks(result) == {"report.Report._repr_html_"}
    assert "Report.render_text" not in {
        row["name"] for row in result["unused_functions"]
    }


def test_display_binds_static_and_instance_methods(tmp_path):
    result = _scan(
        tmp_path,
        """
from IPython.display import display

class Report:
    @staticmethod
    def _repr_html_():
        return build_table()

    def _repr_svg_(self):
        return "<svg/>"

def build_table():
    return "table"

display(Report())
""",
    )
    assert _callbacks(result) == {
        "report.Report._repr_svg_",
        "report.Report._repr_html_",
    }
    assert not result["unused_functions"]


def test_local_ipython_module_does_not_prove_a_display_call(tmp_path):
    (tmp_path / "IPython.py").write_text(
        "def start_ipython(user_ns): return None\n", encoding="utf-8"
    )
    result = _scan(
        tmp_path,
        """
from IPython import start_ipython

class Report:
    def _ipython_key_completions_(self):
        return ["column"]

start_ipython(user_ns={"obj": Report()})
""",
    )
    assert not _callbacks(result)
