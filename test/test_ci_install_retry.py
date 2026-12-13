import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
BASE_SHA = "a" * 40
STEPS = [
    ("skylos.yaml", "Install trusted PR renderer", "TRUSTED_BASE_SHA"),
    ("postgres-policy.yml", "Check changed production migrations", "BASE_SHA"),
]
FAKE_PYTHON = """#!/bin/bash
echo "$*" >> "$CALLS"
case "$*" in
  "-I -m venv "*) mkdir -p "$4/bin" && cp "$0" "$4/bin/python" ;;
  *"pip install"*) [[ $(grep -c "pip install" "$CALLS") -gt $FAILURES ]] ;;
esac
"""


def _step_script(workflow, name):
    jobs = yaml.safe_load((WORKFLOWS / workflow).read_text(encoding="utf-8"))["jobs"]
    return next(
        step["run"]
        for job in jobs.values()
        for step in job["steps"]
        if step.get("name") == name
    )


def _executable(path, text):
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)


@pytest.mark.skipif(
    os.name == "nt" or shutil.which("bash") is None, reason="runs the step in bash"
)
@pytest.mark.parametrize(("workflow", "name", "sha_variable"), STEPS)
@pytest.mark.parametrize(
    ("failures", "installs", "passes"), [(0, 1, True), (2, 3, True), (9, 3, False)]
)
def test_a_dropped_download_is_retried(
    tmp_path, workflow, name, sha_variable, failures, installs, passes
):
    tools = tmp_path / "tools"
    tools.mkdir()
    _executable(tools / "python", FAKE_PYTHON)
    _executable(tools / "sleep", "#!/bin/bash\n")
    calls = tmp_path / "calls"
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", _step_script(workflow, name)],
        env={
            "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}",
            "RUNNER_TEMP": str(tmp_path),
            "CALLS": str(calls),
            "FAILURES": str(failures),
            "HEAD_SHA": "b" * 40,
            sha_variable: BASE_SHA,
        },
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    ran = calls.read_text(encoding="utf-8").splitlines()
    assert (result.returncode == 0) is passes, result.stderr
    assert sum("pip install" in call for call in ran) == installs
    assert all(call.endswith(BASE_SHA) for call in ran if "pip install" in call)
    assert passes or not any("skylos.cli" in call for call in ran)
