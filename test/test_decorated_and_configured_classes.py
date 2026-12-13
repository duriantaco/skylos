import json
from textwrap import dedent

import pytest

from skylos.analyzer import analyze

REGISTRY = """
import functools
from dataclasses import dataclass

KNOWN = {}
SEEN = []


class Model:
    @classmethod
    def register(cls, ext):
        def add(target):
            KNOWN[(cls, ext)] = target
            return target

        return add

    @classmethod
    def describe(cls, text):
        def add(target):
            target.text = text
            return target

        return add


class Registry:
    def __init__(self):
        self.items = {}

    def add(self, name):
        def wrap(target):
            self.items[name] = target
            return target

        return wrap

    def plain(self, target):
        self._save(target)
        return target

    def _save(self, target):
        self.items[target.__name__] = target


MODELS = Registry()


def through_method(model, ext):
    return model.register(ext)


def only_describes(model, text):
    return model.describe(text)


def stores(target):
    SEEN.append(target)
    return target


def stores_global(target):
    global ACTIVE
    ACTIVE = target
    return target


def stores_attribute(target):
    setattr(MODELS, "active", target)
    return target


def stores_alias(target):
    candidate = target
    KNOWN["active"] = candidate
    return target


def stores_conditionally(target):
    if SEEN:
        target = SEEN[0]
    SEEN.append(target)
    return target


def replaces_local(target):
    candidate = target
    candidate = object()
    SEEN.append(candidate)
    return target


def uses_local(target):
    candidate = target
    candidate.label = "example"
    return candidate


def stores_by_name(name):
    def wrap(target):
        KNOWN[name] = target
        return target

    return wrap


def stores_in_lambda(name):
    return lambda target: KNOWN.setdefault(name, target)


def stores_with_options(target=None, *, name=None):
    if target is None:
        return functools.partial(stores_with_options, name=name)
    KNOWN[name] = target
    return target


def hands_on(target):
    return keep_for_later(target)


def keep_for_later(target):
    SEEN.append(target)
    return target


def returns_it(target):
    return target


def names_it(target):
    target.label = target.__name__
    print(f"made {target.__name__}")
    return target


def labels(text):
    def wrap(target):
        setattr(target, "label", text)
        return target

    return wrap


def shapes(target):
    return dataclass(target)


def show():
    print(KNOWN, SEEN, MODELS.items)
"""


def _unused(root):
    result = json.loads(analyze(str(root), conf=60, grep_verify=True))
    return {
        item["name"].rsplit(".", 1)[-1]
        for key, items in result.items()
        if key.startswith("unused_") and isinstance(items, list)
        for item in items
    }


def _project(tmp_path, files):
    files = {"pyproject.toml": "[project]\nname = 'shop'\n", **files}
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(dedent(text), encoding="utf-8")
    return tmp_path


def _decorated(tmp_path, decorator, imports="from shop import registry"):
    return _project(
        tmp_path,
        {
            "shop/__init__.py": "",
            "shop/registry.py": REGISTRY,
            "shop/models.py": f"{imports}\n\n\n{decorator}\nclass Importer:\n    size = 1\n",
            "app.py": (
                "import shop.models\n"
                "from shop.registry import show\n\n"
                "show()\nprint(shop.models)\n"
            ),
        },
    )


@pytest.mark.parametrize(
    "decorator",
    [
        "@registry.through_method(registry.Model, 'hf')",
        "@registry.Model.register('hf')",
        "@registry.MODELS.add('hf')",
        "@registry.MODELS.plain",
        "@registry.stores",
        "@registry.stores_global",
        "@registry.stores_attribute",
        "@registry.stores_alias",
        "@registry.stores_conditionally",
        "@registry.stores_by_name('hf')",
        "@registry.stores_in_lambda('hf')",
        "@registry.stores_with_options",
        "@registry.stores_with_options(name='hf')",
        "@registry.hands_on",
        "@registry.returns_it\n@registry.stores",
    ],
)
def test_class_a_project_decorator_stores_is_used(tmp_path, decorator):
    assert "Importer" not in _unused(_decorated(tmp_path, decorator))


@pytest.mark.parametrize(
    ("imports", "decorator"),
    [
        ("import plugins", "@plugins.register('hf')"),
        ("from plugins import MODELS", "@MODELS.register_module()"),
        ("from plugins import node", "@node"),
        ("from plugins import Registry\n\nMODELS = Registry()", "@MODELS.item('hf')"),
    ],
)
def test_class_given_to_unseen_code_is_used(tmp_path, imports, decorator):
    assert "Importer" not in _unused(_decorated(tmp_path, decorator, imports))


@pytest.mark.parametrize(
    ("imports", "decorator"),
    [
        ("from shop import registry", "@registry.returns_it"),
        ("from shop import registry", "@registry.uses_local"),
        ("from shop import registry", "@registry.replaces_local"),
        ("from shop import registry", "@registry.names_it"),
        ("from shop import registry", "@registry.labels('hf')"),
        ("from shop import registry", "@registry.shapes"),
        ("from shop import registry", "@registry.only_describes(registry.Model, 'hf')"),
        ("from dataclasses import dataclass", "@dataclass"),
        ("from dataclasses import dataclass", "@dataclass(frozen=True)"),
        ("import functools", "@functools.total_ordering"),
        ("from typing import final", "@final"),
        ("import attr", "@attr.s(auto_attribs=True)"),
        ("from attrs import define", "@define(frozen=True)"),
        ("from pydantic.dataclasses import dataclass", "@dataclass(frozen=True)"),
        ("import torch", "@torch.no_grad()"),
    ],
)
def test_class_a_decorator_only_shapes_stays_unused(tmp_path, imports, decorator):
    assert "Importer" in _unused(_decorated(tmp_path, decorator, imports))


def _configured(tmp_path, name, text):
    return _project(
        tmp_path,
        {
            "shop/__init__.py": "",
            "shop/nn/__init__.py": "from shop.nn.layers import Exported\n",
            "shop/nn/layers.py": """
                class Named:
                    size = 1


                class Exported:
                    size = 1


                class Spare:
                    size = 1


                def build():
                    return 1
            """,
            "app.py": "import shop.nn.layers\n\nprint(shop.nn.layers)\n",
            name: text,
        },
    )


@pytest.mark.parametrize(
    ("name", "text", "used"),
    [
        ("conf/a.yaml", "loss:\n  _target_: shop.nn.layers.Named\n", {"Named"}),
        ("conf/a.yml", "- class_path: 'shop.nn.Exported'\n", {"Exported"}),
        ("conf/a.ini", "[run]\nfactory = shop.nn.layers:build\n", {"build"}),
        ("conf/a.toml", "cls = \"shop.nn.layers.Named\"  # shop.nn.layers.Spare\n", {"Named"}),
        ("conf/a.yaml", "# _target_: shop.nn.layers.Named\nsize: 1\n", set()),
        ("conf/a.yaml", "note: other.nn.layers.Named\n", set()),
        ("conf/a.yaml", "file: shop.nn.layers.Named.py\n", set()),
    ],
)
def test_full_path_in_a_config_file_uses_the_class(tmp_path, name, text, used):
    names = {"Named", "Exported", "build"}
    before = _unused(_configured(tmp_path / "before", "conf/empty.yaml", "size: 1\n"))
    after = _unused(_configured(tmp_path / "after", name, text))
    assert before & (names - {"Exported"}) == names - {"Exported"}
    assert (before - after) & names == used & before
    assert "Spare" in after


def test_delegating_factory_does_not_interrupt_other_liveness_checks(tmp_path):
    root = _project(
        tmp_path,
        {
            "models.py": """
                from plugins import active

                class Adapter:
                    def register(self, registry):
                        return registry.register(self)

                def wrap(registry):
                    return registry.register("item")

                @wrap(active)
                class Registered:
                    pass

                class Configured:
                    pass

                class Unused:
                    pass
            """,
            "app.yaml": "model: models.Configured\n",
        },
    )
    unused = _unused(root)
    assert unused.isdisjoint({"Registered", "Configured"})
    assert "Unused" in unused


def test_excluded_config_cannot_keep_an_unused_class_alive(tmp_path):
    root = _configured(tmp_path, "archive/old.yaml", "model: shop.nn.layers.Named\n")
    assert "Named" not in _unused(root)
    result = json.loads(analyze(str(root), exclude_folders=["archive"], grep_verify=True))
    assert "Named" in {item["name"] for item in result["unused_classes"]}
