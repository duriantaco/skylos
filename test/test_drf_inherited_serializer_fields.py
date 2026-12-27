"""Fields declared on serializers that reach DRF only through project classes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from skylos.analyzer import analyze

_PARTS = """\
from rest_framework import serializers


class Stamp(serializers.Serializer):
    by = serializers.CharField()


class Cents(serializers.IntegerField):
    pass


class Parcel(serializers.Serializer):
    label = serializers.CharField()

    class Meta:
        fields = ("label",)
"""


def _unused_variables(root: Path, sources: dict[str, str]) -> set[str]:
    for name, source in sources.items():
        (root / name).write_text(source, encoding="utf-8")
    result = json.loads(analyze(str(root), grep_verify=False))
    assert not result.get("analysis_errors")
    return {item["name"] for item in result["unused_variables"]}


def _scan_child(root: Path, body: str, header: str = "") -> set[str]:
    child = (
        "from rest_framework import serializers\n"
        "from parts import Cents, Parcel, Stamp\n"
        f"{header}\n\n"
        "class TrackedParcel(Parcel):\n"
        f"{body}\n\n"
        "print(TrackedParcel().data)\n"
    )
    return _unused_variables(root, {"parts.py": _PARTS, "child.py": child})


@pytest.mark.parametrize(
    "fields",
    [
        '(*Parcel.Meta.fields, "stamps")',
        'Parcel.Meta.fields + ("stamps",)',
        '[*Parcel.Meta.fields, "stamps"]',
        'list(Parcel.Meta.fields) + ["stamps"]',
        '"__all__"',
    ],
)
def test_nested_serializer_field_is_used_whatever_meta_says(tmp_path, fields):
    body = (
        "    stamps = Stamp(many=True, read_only=True)\n\n"
        "    class Meta(Parcel.Meta):\n"
        f"        fields = {fields}\n"
    )
    assert "stamps" not in _scan_child(tmp_path, body)


@pytest.mark.parametrize(
    "value",
    [
        "Stamp()",
        "Stamp(many=True)",
        "parts.Stamp()",
        "Cents()",
        "serializers.ListSerializer(child=Stamp())",
        "Inline()",
    ],
)
def test_field_instances_on_inherited_serializer_are_used(tmp_path, value):
    body = (
        "    class Inline(serializers.Serializer):\n"
        "        note = serializers.CharField()\n\n"
        f"    stamps = {value}\n"
    )
    assert "stamps" not in _scan_child(tmp_path, body, header="import parts")


def test_field_class_spelled_with_its_full_module_path(tmp_path):
    child = (
        "import rest_framework.serializers\n"
        "from parts import Parcel\n\n\n"
        "class Child(Parcel):\n"
        "    stamps = rest_framework.serializers.ListSerializer(child=Parcel())\n\n\n"
        "print(Child().data)\n"
    )
    sources = {"parts.py": _PARTS, "child.py": child}
    assert "stamps" not in _unused_variables(tmp_path, sources)


def test_serializer_inheritance_across_several_modules(tmp_path):
    sources = {
        "parts.py": _PARTS,
        "middle.py": "from parts import Parcel\n\n\nclass Middle(Parcel):\n    pass\n",
        "child.py": (
            "from middle import Middle\n"
            "from parts import Stamp as Mark\n\n\n"
            "class Child(Middle):\n"
            "    stamps: Mark = Mark()\n"
            "    leftover = 5\n\n\n"
            "print(Child().data)\n"
        ),
    }
    unused = _unused_variables(tmp_path, sources)
    assert "stamps" not in unused
    assert "leftover" in unused


@pytest.mark.parametrize(
    "value",
    [
        "5",
        "Helper()",
        "Helper(many=True)",
        "serializers.ValidationError('x')",
        "Problem('x')",
    ],
)
def test_non_field_attribute_on_inherited_serializer_is_reported(tmp_path, value):
    header = (
        "class Helper:\n    pass\n\n\n"
        "class Problem(serializers.ValidationError):\n    pass\n"
    )
    assert "leftover" in _scan_child(tmp_path, f"    leftover = {value}\n", header)


def test_rebound_field_is_reported(tmp_path):
    body = "    stamps = Stamp()\n    stamps = None\n"
    assert "stamps" in _scan_child(tmp_path, body)


@pytest.mark.parametrize("base", ["", "(Plain)"])
def test_same_call_on_a_class_that_is_not_a_serializer_is_reported(tmp_path, base):
    child = (
        "from parts import Stamp\n\n\n"
        "class Plain:\n    pass\n\n\n"
        f"class Holder{base}:\n"
        "    stamps = Stamp(many=True)\n\n\n"
        "print(Holder)\n"
    )
    unused = _unused_variables(tmp_path, {"parts.py": _PARTS, "child.py": child})
    assert "stamps" in unused
