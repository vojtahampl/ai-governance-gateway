"""NAME_FILE secret indirection (POZ-04): docker-secrets / vault-agent pattern."""

import pytest

from app.config.settings import load_file_secrets


def test_file_pointer_loads_value(tmp_path):
    f = tmp_path / "secret"
    f.write_text("s3cret-value\n", encoding="utf-8")
    env = {"SECRET_KEY_FILE": str(f)}
    assert load_file_secrets(env) == ["SECRET_KEY"]
    assert env["SECRET_KEY"] == "s3cret-value"  # stripped


def test_explicit_value_wins_over_file(tmp_path):
    f = tmp_path / "secret"
    f.write_text("from-file", encoding="utf-8")
    env = {"SECRET_KEY": "explicit", "SECRET_KEY_FILE": str(f)}
    assert load_file_secrets(env) == []
    assert env["SECRET_KEY"] == "explicit"


def test_dangling_pointer_fails_loudly(tmp_path):
    env = {"AUDIT_HMAC_KEY_FILE": str(tmp_path / "missing")}
    with pytest.raises(RuntimeError, match="AUDIT_HMAC_KEY_FILE"):
        load_file_secrets(env)


def test_no_pointers_is_noop():
    env = {"SOMETHING_ELSE": "x"}
    assert load_file_secrets(env) == []
