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


def _unused(tmp_path, source, kind="unused_functions"):
    (tmp_path / "report.py").write_text(source, encoding="utf-8")
    result = json.loads(
        analyze(str(tmp_path), conf=0, grep_verify=False, grep_cache=False)
    )
    assert not result["analysis_errors"]
    return {row["name"] for row in result[kind]}


@pytest.mark.parametrize("hook", HOOKS)
def test_hook_and_its_helper_are_used(tmp_path, hook):
    source = f"""
class Report:
    def {hook}(self):
        return self._body()

    def _body(self):
        return "body"

    def _repr_unknown_(self):
        return "body"


print(Report())
"""
    assert _unused(tmp_path, source) == {"Report._repr_unknown_"}


def test_hook_parameters_are_fixed_by_ipython(tmp_path):
    source = """
class Report:
    def _repr_mimebundle_(self, include=None, exclude=None):
        return {}

    def __str__(self):
        return self.title(1)

    def title(self, width):
        return "report"


print(Report())
"""
    assert _unused(tmp_path, source, "unused_parameters") == {"width"}


def test_hook_assigned_in_the_class_body_is_used(tmp_path):
    source = """
class Report:
    def to_html(self):
        _repr_png_ = 1
        return "report"

    _repr_html_ = to_html


_repr_svg_ = 1
print(Report())
"""
    names = _unused(tmp_path, source, "unused_variables")
    assert {name.rsplit(".", 1)[-1] for name in names} == {"_repr_png_", "_repr_svg_"}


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
