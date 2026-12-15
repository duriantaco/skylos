"""SKY-D207/D208: a digest cut to 64 bits or fewer names data rather than
protecting it. SKY-D345: severity follows what a moved Hub revision can
change. Each case sits next to the variant that keeps its weight."""

from pathlib import Path

import pytest

from skylos.rules.danger.danger import scan_ctx


def _findings(tmp_path: Path, code: str, rule_id: str) -> list[dict]:
    path = tmp_path / "module.py"
    path.write_text(code, encoding="utf-8")
    return [f for f in scan_ctx(tmp_path, [path]) if f["rule_id"] == rule_id]


def _reason(finding: dict):
    return (finding.get("low_risk_context") or {}).get("reason")


@pytest.mark.parametrize(
    "expression,rule_id",
    [
        ("hashlib.sha1(session_id.encode()).hexdigest()[:16]", "SKY-D208"),
        ("hashlib.md5(user_id.encode()).digest()[:8]", "SKY-D207"),
        ("hashlib.md5(account.encode()).hexdigest()[4:12]", "SKY-D207"),
    ],
)
def test_a_short_digest_of_an_identity_names_it(tmp_path, expression, rule_id):
    code = f"import hashlib\n\ndef cache_name(session_id, user_id, account):\n    return {expression}\n"
    (finding,) = _findings(tmp_path, code, rule_id)
    assert _reason(finding) == "truncated-digest-name"


@pytest.mark.parametrize(
    "expression,rule_id",
    [
        ("hashlib.md5(password.encode()).hexdigest()[:8]", "SKY-D207"),
        ("hashlib.sha1(api_token.encode()).hexdigest()[:12]", "SKY-D208"),
        ("hashlib.sha1(session_id.encode()).hexdigest()", "SKY-D208"),
        ("hashlib.sha1(session_id.encode()).hexdigest()[:40]", "SKY-D208"),
        ("hashlib.md5(user_id.encode()).hexdigest()[:24]", "SKY-D207"),
    ],
)
def test_credentials_and_long_digests_keep_their_finding(tmp_path, expression, rule_id):
    code = f"import hashlib\n\ndef derive(password, api_token, session_id, user_id):\n    return {expression}\n"
    (finding,) = _findings(tmp_path, code, rule_id)
    assert _reason(finding) is None


@pytest.mark.parametrize(
    "call,severity",
    [
        ('AutoTokenizer.from_pretrained("org/model")', "LOW"),
        ('AutoConfig.from_pretrained("org/model")', "LOW"),
        ('BertTokenizerFast.from_pretrained("org/model")', "LOW"),
        ('AutoImageProcessor.from_pretrained("org/model")', "LOW"),
        ('load_dataset("org/reviews")', "MEDIUM"),
        ('AutoModelForCausalLM.from_pretrained("org/model")', "HIGH"),
        ('AutoTokenizer.from_pretrained("org/model", trust_remote_code=True)', "HIGH"),
        ('hf_hub_download("org/model", "weights.bin")', "HIGH"),
        ('hf_hub_download("org/model", "config.json")', "LOW"),
        ('hf_hub_download("org/model", filename="labels.txt")', "LOW"),
        ('hf_hub_download("org/model", "model.safetensors")', "HIGH"),
        ('hf_hub_download("org/model", "modeling.py")', "HIGH"),
        ('hf_hub_download("org/model", "config.json", **options)', "HIGH"),
        ('hf_hub_download("org/model", "config.json", trust_remote_code=True)', "HIGH"),
        ('hf_hub_download(*("org/model", "weights.bin"), "config.json")', "HIGH"),
    ],
)
def test_hub_revision_severity_follows_the_artifact(tmp_path, call, severity):
    code = (
        "from transformers import AutoConfig, AutoImageProcessor, AutoModelForCausalLM\n"
        "from transformers import AutoTokenizer, BertTokenizerFast\n"
        "from datasets import load_dataset\n"
        "from huggingface_hub import hf_hub_download\n\n"
        "options = {}\n"
        f"artifact = {call}\n"
    )
    findings = _findings(tmp_path, code, "SKY-D345")
    assert [finding["severity"] for finding in findings] == [severity]
