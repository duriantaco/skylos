"""Model loads that cannot run a stranger's pickle stay quiet; every way the
proof can fail keeps the finding."""

from pathlib import Path

import pytest

from skylos.analysis.ast_cache import python_ast_cache_session
from skylos.rules.danger.danger import scan_ctx

LOAD = "import torch\n\n\ndef restore(path):\n    return torch.load(path)\n"


def _rows(root: Path, files: dict, rule: str):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    with python_ast_cache_session():
        found = scan_ctx(root, [root / name for name in files if name.endswith(".py")])
    return sorted(
        (Path(row["file"]).name, row["line"], row["severity"])
        for row in found
        if row["rule_id"] == rule
    )


@pytest.mark.parametrize(
    "manifest",
    [
        {"requirements.txt": "torch>=2.6\n"},
        {"requirements.txt": "torch==2.7.1\nnumpy\n"},
        {"pyproject.toml": "[project]\nname='x'\ndependencies=['torch>=2.8,<3']\n"},
        {"pyproject.toml": "[tool.poetry.dependencies]\ntorch='^2.6'\n"},
    ],
)
def test_torch_load_keeps_quiet_when_declared_torch_loads_weights_only(tmp_path, manifest):
    assert _rows(tmp_path, {"app.py": LOAD, **manifest}, "SKY-D265") == []


def test_inline_script_metadata_counts_as_the_declaration(tmp_path):
    script = "# /// script\n# dependencies = ['torch>=2.6']\n# ///\n" + LOAD
    assert _rows(tmp_path, {"app.py": script}, "SKY-D265") == []


def test_torch_serialization_load_follows_the_same_default(tmp_path):
    code = "from torch.serialization import load\n\n\ndef restore(path):\n    return load(path)\n"
    assert _rows(tmp_path, {"app.py": code, "requirements.txt": "torch>=2.6\n"}, "SKY-D265") == []
    assert _rows(tmp_path / "bare", {"app.py": code}, "SKY-D265") != []


@pytest.mark.parametrize(
    "files",
    [
        {},
        {"requirements.txt": "torch\n"},
        {"requirements.txt": "torch>=2.4\n"},
        {"requirements.txt": "torch>=2.6\n-r missing.txt\n"},
        {"pyproject.toml": "[tool.poetry.dependencies]\ntorch='^2.1'\n"},
        {"pyproject.toml": "[project]\nname='x'\ndynamic=['dependencies']\n", "requirements.txt": "torch>=2.6\n"},
        {"requirements.txt": "torch>=2.6\n", "uv.lock": "version = 1\n[[package]]\nname = 'torch'\nversion = '2.5.1'\n"},
        {"requirements.txt": "torch>=2.6\n", "environment.yml": "dependencies:\n  - pytorch=2.1\n"},
        {"requirements.txt": "torch>=2.6\n", "Dockerfile": "ENV TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD=1\n"},
        {"requirements.txt": "torch>=2.6\n", "boot.py": "import os\nos.environ['TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD'] = '1'\n"},
        {"requirements.txt": "torch>=2.6\n", "compat.py": "import functools\nimport torch\ntorch.load = functools.partial(torch.load, weights_only=False)\n"},
    ],
    ids=[
        "no-manifest", "unbounded", "older-floor", "unresolved-include", "caret-older",
        "dynamic-deps", "lock-pins-older", "conda-env", "opt-out-env", "opt-out-code",
        "load-replaced",
    ],
)
def test_torch_load_without_proof_of_the_default_still_reports(tmp_path, files):
    assert _rows(tmp_path, {"app.py": LOAD, **files}, "SKY-D265") != []


@pytest.mark.parametrize(
    "older", ["pkg/requirements.txt", "deploy/requirements-gpu.txt", "tools/setup.py"]
)
def test_any_older_torch_declared_in_the_project_keeps_the_finding(tmp_path, older):
    text = (
        "from setuptools import setup\nsetup(name='t', install_requires=['torch==2.1'])\n"
        if older.endswith(".py")
        else "torch==2.1\n"
    )
    files = {"requirements.txt": "torch==2.7.0\n", "pkg/app.py": LOAD, older: text}
    assert _rows(tmp_path, files, "SKY-D265") != []


def test_an_installed_environment_inside_the_project_is_not_a_declaration(tmp_path):
    files = {
        "requirements.txt": "torch>=2.6\n",
        "app.py": LOAD,
        ".venv/pyvenv.cfg": "home = /usr/bin\n",
        ".venv/lib/torch/serialization.py": "FLAG = 'TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD'\n",
        ".venv/lib/legacy/requirements.txt": "torch==1.13\n",
    }
    assert _rows(tmp_path, files, "SKY-D265") == []


@pytest.mark.parametrize(
    "call",
    [
        "torch.load(path, weights_only=False)",
        "torch.load(path, pickle_module=pickle)",
        "torch.load(path, None, pickle)",
        "torch.load(path, **options)",
        "torch.load(*args)",
    ],
)
def test_calls_that_leave_the_default_still_report(tmp_path, call):
    code = (
        "import pickle\nimport torch\n\n\n"
        f"def restore(path, *args, **options):\n    return {call}\n"
    )
    assert _rows(tmp_path, {"app.py": code, "requirements.txt": "torch>=2.6\n"}, "SKY-D265") != []


OWN_CACHE = (
    "import os\nimport numpy as np\n\n"
    "WORK = os.environ.get('WORK_DIR', 'work')\n"
    "cache = os.path.join(WORK, 'features.npz')\n"
    "if os.path.exists(cache):\n"
    "    data = np.load(cache, allow_pickle=True)\n"
    "    print(f'loaded {cache}')\n"
    "else:\n"
    "    np.savez(cache, rows=[1])\n"
)


@pytest.mark.parametrize(
    "code",
    [
        OWN_CACHE,
        "import os\nimport numpy as np\n\n\ndef features():\n"
        "    cache = os.path.join(os.path.dirname(__file__), 'features.npz')\n"
        "    if os.path.exists(cache):\n        return np.load(cache, allow_pickle=True)\n"
        "    np.savez(cache, rows=[1])\n",
        "import os\nimport torch\n\nCKPT = os.path.join('runs', 'last.pt')\n\n\n"
        "def save(model):\n    torch.save(model, CKPT)\n\n\n"
        "def restore():\n    return torch.load(CKPT, weights_only=False)\n",
        "import joblib\nfrom pathlib import Path\n\nMODEL = Path(__file__).parent / 'model.joblib'\n\n\n"
        "def train(model):\n    MODEL.parent.mkdir(parents=True, exist_ok=True)\n"
        "    joblib.dump(model, MODEL)\n\n\n"
        "def restore():\n    return joblib.load(MODEL)\n",
    ],
    ids=["module-cache", "function-cache", "torch-checkpoint", "joblib-model"],
)
def test_loading_a_preexisting_file_still_reports(tmp_path, code):
    assert _rows(tmp_path, {"app.py": code}, "SKY-D265") != []


@pytest.mark.parametrize(
    "code",
    [
        OWN_CACHE.replace("    np.savez(cache, rows=[1])\n", "    pass\n"),
        OWN_CACHE.replace("os.path.join(WORK, ", "os.path.join('/tmp', "),
        OWN_CACHE.replace("WORK = os.environ.get('WORK_DIR', 'work')", "import tempfile\nWORK = tempfile.gettempdir()"),
        OWN_CACHE.replace("cache = os.path.join(WORK, 'features.npz')", "cache = f'/tmp/{os.getpid()}/features.npz'"),
        OWN_CACHE.replace("if os.path.exists(cache):", "import urllib.request\nurllib.request.urlretrieve('https://example.invalid/f.npz', cache)\nif True:"),
        OWN_CACHE.replace("cache = os.path.join(WORK, 'features.npz')", "import sys\ncache = sys.argv[1]"),
        OWN_CACHE.replace("WORK = os.environ.get('WORK_DIR', 'work')", "from helpers import work_dir\nWORK = work_dir()"),
        OWN_CACHE.replace("if os.path.exists(cache):", "cache = input()\nif True:"),
        "import os\nimport numpy as np\n\n\ndef features(folder):\n"
        "    cache = os.path.join(folder, 'features.npz')\n"
        "    data = np.load(cache, allow_pickle=True)\n    np.savez(cache, rows=[1])\n",
        "import os\nimport numpy as np\nimport torch\n\nCKPT = os.path.join('runs', 'last.pt')\n\n\n"
        "def save(model):\n    np.save(CKPT, model)\n\n\n"
        "def restore():\n    return torch.load(CKPT, weights_only=False)\n",
        "import joblib\n\nMODEL = 'model.joblib'\n\n\ndef train(model):\n    joblib.dump(model, MODEL)\n\n\n"
        "def restore(MODEL):\n    return joblib.load(MODEL)\n",
        "import joblib\n\nMODEL = 'model.joblib'\n\n\ndef choose(path):\n    global MODEL\n    MODEL = path\n\n\n"
        "def train(model):\n    joblib.dump(model, MODEL)\n\n\ndef restore():\n    return joblib.load(MODEL)\n",
        "import joblib\nimport shutil\n\nMODEL = 'model.joblib'\n\n\ndef fetch(source):\n    shutil.copy(source, MODEL)\n\n\n"
        "def train(model):\n    joblib.dump(model, MODEL)\n\n\ndef restore():\n    return joblib.load(MODEL)\n",
        "import joblib\nimport shutil\nfrom pathlib import Path\n\nMODEL = Path('out') / 'model.joblib'\n\n\n"
        "def fetch(source):\n    shutil.copytree(source, MODEL.parent, dirs_exist_ok=True)\n\n\n"
        "def train(model):\n    joblib.dump(model, MODEL)\n\n\ndef restore():\n    return joblib.load(MODEL)\n",
    ],
    ids=[
        "never-saved", "shared-tmp-literal", "gettempdir", "tmp-fstring", "also-downloaded",
        "operator-path", "unknown-folder-call", "rebound", "parameter-folder", "other-serializer", "shadowed-name",
        "global-rebind", "copied-in", "folder-copied-in",
    ],
)
def test_load_that_another_party_can_supply_still_reports(tmp_path, code):
    assert _rows(tmp_path, {"app.py": code}, "SKY-D265") != []


HUB = "from pathlib import Path\nfrom transformers import AutoTokenizer\n\n\n"


@pytest.mark.parametrize("method", ["resolve()", "absolute()"])
def test_absolute_pathlib_path_is_a_local_model_not_a_hub_repo(tmp_path, method):
    code = HUB + f"def load(args):\n    return AutoTokenizer.from_pretrained(Path(args.model).{method})\n"
    assert _rows(tmp_path, {"app.py": code}, "SKY-D345") == []


def test_absolute_local_directory_lowers_remote_code_to_medium(tmp_path):
    code = HUB + (
        "def load(args):\n    folder = Path(args.model).resolve()\n"
        "    return AutoTokenizer.from_pretrained(str(folder), trust_remote_code=True)\n"
    )
    assert _rows(tmp_path, {"app.py": code}, "SKY-D213") == [("app.py", 7, "MEDIUM")]
    assert _rows(tmp_path, {"app.py": code}, "SKY-D345") == []


@pytest.mark.parametrize(
    "reference",
    [
        "Path(args.model)",
        "args.model.resolve()",
        "Path(args.model).expanduser()",
    ],
)
def test_paths_that_can_still_name_a_hub_repo_report(tmp_path, reference):
    code = HUB + f"def load(args):\n    return AutoTokenizer.from_pretrained({reference})\n"
    assert _rows(tmp_path, {"app.py": code}, "SKY-D345") != []


def test_hub_repo_with_remote_code_stays_high(tmp_path):
    code = HUB + "def load():\n    return AutoTokenizer.from_pretrained('org/model', trust_remote_code=True)\n"
    assert _rows(tmp_path, {"app.py": code}, "SKY-D213") == [("app.py", 6, "HIGH")]


@pytest.mark.parametrize(
    "manifest",
    [
        {"requirements.txt": "torch>=2.6; sys_platform == 'win32'\n"},
        {"requirements.txt": "-c exact.txt\n", "exact.txt": "torch==2.7\n"},
        {"other-project/requirements.txt": "torch==2.7\n"},
        {"pyproject.toml": "[dependency-groups]\ntrain=['torch~=2.6.0']\n"},
        {
            "pyproject.toml": "[project]\nname='x'\n"
            "[project.optional-dependencies]\ntrain=['torch>=2.6']\n"
        },
    ],
)
def test_optional_torch_requirement_alone_cannot_prove_the_default(tmp_path, manifest):
    assert _rows(tmp_path, {"app.py": LOAD, **manifest}, "SKY-D265") != []


@pytest.mark.parametrize(
    "override",
    [
        "import torch as t\nt.load = load_full_model\n",
        "import torch\ntorch.serialization.load = load_full_model\n",
        "from torch import serialization as storage\nstorage.load = load_full_model\n",
    ],
)
def test_project_replacement_disables_version_proof(tmp_path, override):
    files = {"app.py": LOAD, "compat.py": override, "requirements.txt": "torch>=2.6\n"}
    assert _rows(tmp_path, files, "SKY-D265") == [("app.py", 5, "CRITICAL")]


@pytest.mark.parametrize(
    "save",
    [
        "if enabled:\n    torch.save(model, artifact)",
        "def save_elsewhere():\n    torch.save(model, artifact)",
    ],
)
def test_own_output_requires_a_save_on_the_load_path(tmp_path, save):
    code = f"import torch\nartifact = 'state.pt'\n{save}\ntorch.load(artifact)\n"
    assert _rows(tmp_path, {"app.py": code}, "SKY-D265") != []


def test_numpy_saver_with_a_different_output_path_does_not_prove_ownership(tmp_path):
    code = (
        "import numpy as np\nartifact = 'array.data'\n"
        "np.save(artifact, [1])\nnp.load(artifact, allow_pickle=True)\n"
    )
    assert _rows(tmp_path, {"app.py": code}, "SKY-D265") != []



@pytest.mark.parametrize(
    "family, filename, save, load",
    [
        ("torch", "model.pt", "torch.save(model, artifact)", "torch.load(artifact)"),
        ("numpy", "data.npy", "numpy.save(artifact, [1])", "numpy.load(artifact, allow_pickle=True)"),
        ("numpy", "data.npz", "numpy.savez(artifact, rows=[1])", "numpy.load(artifact, allow_pickle=True)"),
        ("joblib", "model.joblib", "joblib.dump(model, artifact)", "joblib.load(artifact)"),
    ],
)
def test_loading_the_artifact_written_on_this_path_is_quiet(tmp_path, family, filename, save, load):
    code = (
        f"import {family}\n\ndef restore(model):\n"
        f"    artifact = {filename!r}\n    {save}\n    return {load}\n"
    )
    assert _rows(tmp_path, {"app.py": code}, "SKY-D265") == []


@pytest.mark.parametrize(
    "code",
    [
        "import os, torch\nfrom flask import request\n\n"
        "def handle(model):\n"
        "    ckpt = os.path.join(request.args['dir'], 'model.pt')\n"
        "    torch.save(model, ckpt)\n"
        "    return torch.load(ckpt, weights_only=False)\n",
        "import os, sys, torch\n\n"
        "def handle(model):\n"
        "    ckpt = os.path.join(sys.argv[1], 'model.pt')\n"
        "    torch.save(model, ckpt)\n"
        "    return torch.load(ckpt, weights_only=False)\n",
        "import os, torch\n\n"
        "def handle(model):\n"
        "    ckpt = os.path.join('/', 'tmp', 'model.pt')\n"
        "    torch.save(model, ckpt)\n"
        "    return torch.load(ckpt, weights_only=False)\n",
        "import os, torch\n\n"
        "def handle(model):\n"
        "    ckpt = os.path.join(os.getenv('TMPDIR'), 'model.pt')\n"
        "    torch.save(model, ckpt)\n"
        "    return torch.load(ckpt, weights_only=False)\n",
        "import torch, urllib.request\nfrom pathlib import Path\n\n"
        "def handle(model, url):\n"
        "    ckpt = Path('runs') / 'model.pt'\n"
        "    urllib.request.urlretrieve(url, str(ckpt))\n"
        "    torch.save(model, ckpt)\n"
        "    return torch.load(ckpt, weights_only=False)\n",
    ],
    ids=["request-args", "sys-argv", "split-tmp", "tmpdir-env", "str-urlretrieve"],
)
def test_own_output_rejects_imported_attacker_paths_and_split_tmp(tmp_path, code):
    assert _rows(tmp_path, {"app.py": code}, "SKY-D265") != []


def test_bare_torch_wheel_url_in_requirements_disables_version_proof(tmp_path):
    files = {
        "pyproject.toml": '[project]\nname="a"\nversion="0.1"\ndependencies=["torch>=2.6"]\n',
        "requirements.txt": (
            "https://download.pytorch.org/whl/cu118/"
            "torch-2.1.0%2Bcu118-cp310-cp310-linux_x86_64.whl\n"
        ),
        "app.py": LOAD,
    }
    assert _rows(tmp_path, files, "SKY-D265") == [("app.py", 5, "CRITICAL")]


@pytest.mark.parametrize(
    "manifest",
    [
        {"Pipfile": "[packages]\ntorch = {version = '>=2.6', sys_platform = \"== 'linux'\"}\n"},
        {"Pipfile": "[packages]\ntorch = {version = '>=2.6', path = '../torch'}\n"},
        {
            "pyproject.toml": (
                "[tool.poetry.dependencies]\n"
                "torch = { version = '>=2.6', git = 'https://example.com/torch.git' }\n"
            )
        },
    ],
    ids=["pipfile-platform-marker", "pipfile-path-override", "poetry-git-override"],
)
def test_conditional_or_source_overridden_torch_manifest_stays_reported(tmp_path, manifest):
    assert _rows(tmp_path, {"app.py": LOAD, **manifest}, "SKY-D265") != []
