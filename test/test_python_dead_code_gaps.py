import json
import textwrap

import pytest

from skylos.analyzer import analyze


def _write(root, rel_path, content):
    path = root / rel_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(content).lstrip(), encoding="utf-8")
    return path


def _scan(root):
    return json.loads(analyze(str(root), conf=0, grep_verify=True))


def test_dotted_submodule_import_tracked_separately_from_root_import(tmp_path):
    _write(
        tmp_path,
        "loader.py",
        """
        import torch
        import torch.nn
        import torch.optim
        import torch.utils.data

        def run(model: torch.nn.Module):
            ds = torch.utils.data.Dataset
            return torch.zeros(1), model, ds

        run(None)
        """,
    )
    report = _scan(tmp_path)
    unused_imports = {(item["full_name"], item["line"]) for item in report["unused_imports"]}
    assert ("torch.optim", 3) in unused_imports
    assert all(name != "torch" for name, _ in unused_imports)
    assert all(name != "torch.nn" for name, _ in unused_imports)
    assert all(name != "torch.utils.data" for name, _ in unused_imports)


def test_function_local_import_does_not_collide_with_module_import(tmp_path):
    _write(
        tmp_path,
        "mod.py",
        """
        import json
        import os

        def use_module_json():
            return json.dumps({})

        def unused_local_json():
            import json
            return 1

        def only_local_os():
            import os
            return os.getcwd()

        use_module_json()
        unused_local_json()
        only_local_os()
        """,
    )
    report = _scan(tmp_path)
    unused_imports = {(item["full_name"], item["line"]) for item in report["unused_imports"]}
    assert ("json", 8) in unused_imports
    assert ("json", 1) not in unused_imports
    assert ("os", 2) in unused_imports
    assert ("os", 12) not in unused_imports


def test_sibling_function_local_imports_tracked_independently(tmp_path):
    _write(
        tmp_path,
        "mod.py",
        """
        def first():
            import math
            return math.sqrt(4)

        def second():
            import math
            return 1

        first()
        second()
        """,
    )
    report = _scan(tmp_path)
    unused_imports = {(item["full_name"], item["line"]) for item in report["unused_imports"]}
    assert ("math", 6) in unused_imports
    assert ("math", 2) not in unused_imports


def test_external_module_attribute_call_does_not_credit_dead_free_function(tmp_path):
    _write(
        tmp_path,
        "tok.py",
        """
        import whisper

        def get_tokenizer():
            return "dead"

        def active():
            return whisper.tokenizer.get_tokenizer()

        active()
        """,
    )
    report = _scan(tmp_path)
    unused_funcs = {item["name"] for item in report["unused_functions"]}
    assert "get_tokenizer" in unused_funcs


def test_project_module_attribute_call_still_credits_live_function(tmp_path):
    _write(tmp_path, "pkg/__init__.py", "")
    _write(
        tmp_path,
        "pkg/helpers.py",
        """
        def get_tokenizer():
            return "live"
        """,
    )
    _write(
        tmp_path,
        "pkg/app.py",
        """
        import pkg.helpers as helpers

        def run():
            return helpers.get_tokenizer()

        run()
        """,
    )
    report = _scan(tmp_path)
    unused_funcs = {item["name"] for item in report["unused_functions"]}
    assert "get_tokenizer" not in unused_funcs


def test_src_layout_package_reexport_credited_by_shorter_import(tmp_path):
    _write(
        tmp_path,
        "subproject/src/my_pkg/trainer/__init__.py",
        """
        from .config import TrainConfig
        from .config import UnusedExport

        __all__ = ["Other"]
        """,
    )
    _write(
        tmp_path,
        "subproject/src/my_pkg/trainer/config.py",
        """
        class TrainConfig:
            pass

        class UnusedExport:
            pass
        """,
    )
    _write(
        tmp_path,
        "subproject/src/my_pkg/run.py",
        """
        from my_pkg.trainer import TrainConfig

        def main():
            return TrainConfig()

        main()
        """,
    )
    report = _scan(tmp_path)
    unused_imports = {
        (item["basename"], item["name"]) for item in report["unused_imports"]
    }
    assert ("__init__.py", "TrainConfig") not in unused_imports
    assert ("__init__.py", "UnusedExport") in unused_imports


def test_dynamic_class_attribute_reads_suppress_class_vars_not_dead_locals(tmp_path):
    _write(
        tmp_path,
        "registry.py",
        """
        class Registry:
            model_classes = {}
            encoder_classes = {}

            def dump(self):
                dead_local = 123
                return list(vars(self).items())

            def get_bucket(self, bucket_name):
                return getattr(self, bucket_name)

        class StaticOnly:
            unused_attr = {}

            def ping(self):
                return 1

        reg = Registry()
        reg.dump()
        reg.get_bucket("model_classes")
        StaticOnly().ping()
        """,
    )
    report = _scan(tmp_path)
    unused_vars = {item["name"] for item in report["unused_variables"]}
    assert "model_classes" not in unused_vars
    assert "encoder_classes" not in unused_vars
    assert "dead_local" in unused_vars
    assert "unused_attr" in unused_vars


@pytest.mark.parametrize(
    "source",
    [
        "import xml.etree\nprint(xml)\n",
        "import xml.etree\nprint(xml.__name__)\n",
        "try:\n    import xml.etree\nexcept ImportError:\n    import xml.dom\nprint(xml)\n",
        "def load():\n    import xml.etree\n    return xml\nload()\n",
        "def load():\n    global numbers\n    import fractions as numbers\n"
        "load()\nprint(numbers)\n",
        "def load():\n    global xml\n    import xml.etree\nload()\nprint(xml)\n",
    ],
    ids=[
        "module-root", "module-root-attribute", "alternate-dotted-imports",
        "local-root", "global-alias", "global-dotted-root",
    ],
)
def test_import_that_supplies_a_used_binding_is_not_unused(tmp_path, source):
    _write(tmp_path, "loader.py", source)
    assert _scan(tmp_path)["unused_imports"] == []


@pytest.mark.parametrize("read", ["vars(self)", "self.__dict__"])
def test_instance_dictionary_does_not_read_class_variables(tmp_path, read):
    _write(
        tmp_path,
        "registry.py",
        f"""
        class Registry:
            idle_setting = 1

            def snapshot(self):
                return {read}

        Registry().snapshot()
        """,
    )
    assert "idle_setting" in {item["name"] for item in _scan(tmp_path)["unused_variables"]}


@pytest.mark.parametrize("read", ["vars(cls)", "cls.__dict__", "vars(type(self))"])
def test_class_dictionary_still_reads_class_variables(tmp_path, read):
    parameter = "cls" if "cls" in read else "self"
    decorator = "@classmethod" if parameter == "cls" else ""
    _write(
        tmp_path,
        "registry.py",
        f"""
        class Registry:
            active_setting = 1

            {decorator}
            def snapshot({parameter}):
                return {read}

        Registry().snapshot()
        """,
    )
    assert "active_setting" not in {item["name"] for item in _scan(tmp_path)["unused_variables"]}


def test_external_package_suffix_does_not_keep_local_reexport(tmp_path):
    _write(tmp_path, "pkg/__init__.py", 'from .settings import Setting\n__all__ = []\n')
    _write(tmp_path, "pkg/settings.py", "class Setting: pass\n")
    _write(tmp_path, "consumer.py", "from vendor.pkg import Setting\nprint(Setting)\n")
    assert any(
        item["basename"] == "__init__.py" and item["name"] == "Setting"
        for item in _scan(tmp_path)["unused_imports"]
    )


def test_nested_import_root_credits_only_its_proven_reexport(tmp_path):
    _write(
        tmp_path,
        "service/pkg/__init__.py",
        'from .settings import Setting, Spare\n__all__ = []\n',
    )
    _write(tmp_path, "service/pkg/settings.py", "class Setting: pass\nclass Spare: pass\n")
    _write(tmp_path, "service/consumer.py", "from pkg import Setting\nprint(Setting)\n")
    assert {
        item["name"]
        for item in _scan(tmp_path)["unused_imports"]
        if item["basename"] == "__init__.py"
    } == {"Spare"}


def test_string_label_does_not_keep_a_global_import(tmp_path):
    _write(
        tmp_path,
        "loader.py",
        """
        def setup():
            global numbers
            import fractions as numbers

        setup()
        print("numbers")
        """,
    )
    assert {item["full_name"] for item in _scan(tmp_path)["unused_imports"]} == {
        "fractions"
    }


def test_dotted_attribute_only_keeps_the_referenced_submodule(tmp_path):
    _write(tmp_path, "loader.py", "import xml.etree\nimport xml.dom\nprint(xml.etree)\n")
    assert {item["full_name"] for item in _scan(tmp_path)["unused_imports"]} == {"xml.dom"}
