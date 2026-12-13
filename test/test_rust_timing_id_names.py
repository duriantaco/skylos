from __future__ import annotations

from textwrap import dedent

import pytest

from skylos.visitors.languages.rust import scan_rust_file


def _danger_lines(tmp_path, code: str, rule: str) -> list[int]:
    path = tmp_path / "src" / "main.rs"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dedent(code).lstrip())
    return sorted(f["line"] for f in scan_rust_file(str(path), {})[7] if f["rule_id"] == rule)


def test_id_and_count_fields_of_a_key_are_not_secrets(tmp_path):
    code = """
pub struct ApiKey { pub api_key_id: u64, pub secret_key: String, pub hmac_len: usize }

pub fn find(keys: &[ApiKey], key_id: u64) -> Option<&ApiKey> {
    keys.iter().find(|k| k.api_key_id == key_id)
}

pub fn same_owner(a: &ApiKey, owner_api_key_id: u64) -> bool {
    a.api_key_id == owner_api_key_id
}

pub fn same_len(a: &ApiKey, n: usize) -> bool {
    a.hmac_len == n
}

pub fn integer_param(api_key: u32, other: u32) -> bool {
    api_key == other
}
"""
    assert _danger_lines(tmp_path, code, "SKY-D253") == []


@pytest.mark.parametrize(
    "compare",
    [
        pytest.param("a.secret_key == provided", id="secret-field"),
        pytest.param("expected_hmac == provided", id="prefixed-secret"),
        pytest.param("a.api_key == provided", id="api-key-field"),
        pytest.param("expected_webhook_signature == provided", id="webhook-signature"),
    ],
)
def test_secret_values_compared_with_eq_are_reported(tmp_path, compare):
    code = f"""
pub struct ApiKey {{ pub api_key: String, pub secret_key: String }}

pub fn check(a: &ApiKey, provided: &str, expected_hmac: &str, expected_webhook_signature: &str) -> bool {{
    {compare}
}}
"""
    assert len(_danger_lines(tmp_path, code, "SKY-D253")) == 1


def test_integer_parameter_rebound_to_a_secret_is_still_reported(tmp_path):
    code = """
pub fn check(api_key: u32, provided: &str, stored: &str) -> bool {
    let api_key = stored;
    api_key == provided
}
"""
    assert len(_danger_lines(tmp_path, code, "SKY-D253")) == 1
