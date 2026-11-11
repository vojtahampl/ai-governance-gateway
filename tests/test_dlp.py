"""
Unit tests for DLP (Data Loss Prevention) module.
Tests cover: pattern detection, policy evaluation, and provider-aware blocking.
"""

from app.dlp.detector import scan_text
from app.dlp.policy import PROVIDER_CLOUD, PROVIDER_LOCAL, evaluate

# --- Pattern detection tests ---

def test_scan_detects_private_key():
    text = "Here is my key:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEow..."
    result = scan_text(text)
    assert not result.is_clean
    assert "SECRETS" in result.categories


def test_scan_detects_jwt_token():
    text = "Token: eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.abcdefghijklmnop"
    result = scan_text(text)
    assert not result.is_clean
    assert any(f.pattern_name == "jwt_token" for f in result.findings)


def test_scan_detects_api_key_assignment():
    text = "api_key=sk-abc123def456ghi789jkl012mno345"
    result = scan_text(text)
    assert not result.is_clean
    assert "SECRETS" in result.categories


def test_scan_detects_connection_string():
    text = "DATABASE_URL=postgresql://admin:s3cret@db.example.com:5432/production"
    result = scan_text(text)
    assert not result.is_clean
    assert any(f.pattern_name == "connection_string" for f in result.findings)


def test_scan_detects_email():
    text = "Contact john.doe@company.com for details."
    result = scan_text(text)
    assert not result.is_clean
    assert "PII" in result.categories


def test_scan_detects_czech_birth_number():
    text = "Rodné číslo klienta: 900101/1234"
    result = scan_text(text)
    assert not result.is_clean
    assert "SENSITIVE_NATIONAL_ID" in result.categories


def test_scan_detects_iban():
    text = "Platbu pošlete na IBAN CZ6508000000192000145399"
    result = scan_text(text)
    assert not result.is_clean
    assert "FINANCIAL" in result.categories


def test_scan_detects_payment_card():
    text = "Číslo karty: 4111 1111 1111 1111"
    result = scan_text(text)
    assert not result.is_clean
    assert "FINANCIAL" in result.categories


def test_scan_detects_cz_bank_account():
    text = "Účet: 19-2000145399/0800"
    result = scan_text(text)
    assert not result.is_clean
    assert any(f.pattern_name == "cz_bank_account" for f in result.findings)


def test_scan_detects_internal_ipv4():
    text = "Server is at 192.168.1.100"
    result = scan_text(text)
    assert not result.is_clean
    assert "INTERNAL" in result.categories


def test_scan_detects_ico_cz():
    text = "Firma má IČO 12345678 a sídlo v Praze."
    result = scan_text(text)
    assert not result.is_clean
    assert any(f.pattern_name == "ico_cz" for f in result.findings)


def test_scan_detects_ico_cz_with_colon():
    text = "IČ: 87654321"
    result = scan_text(text)
    assert not result.is_clean
    assert "SENSITIVE_NATIONAL_ID" in result.categories


def test_scan_clean_text():
    text = "What is the capital of France?"
    result = scan_text(text)
    assert result.is_clean
    assert len(result.findings) == 0


def test_scan_preserves_location():
    result = scan_text("some text", location="upload.pdf")
    assert result.location == "upload.pdf"


# --- Policy evaluation tests ---

def test_evaluate_allows_clean_text():
    result = scan_text("Hello, how are you?")
    verdict = evaluate([result], provider_type=PROVIDER_CLOUD)
    assert verdict.action == "ALLOW"
    assert verdict.message_code == "DLP_ALLOW"


def test_evaluate_blocks_secrets_on_cloud():
    result = scan_text("password=SuperSecret123!")
    verdict = evaluate([result], provider_type=PROVIDER_CLOUD)
    assert verdict.action == "BLOCK"
    assert "SECRETS" in verdict.categories


def test_evaluate_blocks_secrets_on_local():
    """Secrets are blocked even on local providers."""
    result = scan_text("password=SuperSecret123!")
    verdict = evaluate([result], provider_type=PROVIDER_LOCAL)
    assert verdict.action == "BLOCK"


def test_evaluate_blocks_financial_on_cloud():
    result = scan_text("IBAN: CZ6508000000192000145399")
    verdict = evaluate([result], provider_type=PROVIDER_CLOUD)
    assert verdict.action == "BLOCK"
    assert "FINANCIAL" in verdict.categories


def test_evaluate_blocks_national_id_on_cloud():
    result = scan_text("RČ: 900101/1234")
    verdict = evaluate([result], provider_type=PROVIDER_CLOUD)
    assert verdict.action == "BLOCK"
    assert "SENSITIVE_NATIONAL_ID" in verdict.categories


def test_evaluate_warns_national_id_on_local():
    """Local provider: national IDs are warned, not blocked."""
    result = scan_text("RČ: 900101/1234")
    verdict = evaluate([result], provider_type=PROVIDER_LOCAL)
    assert verdict.action == "WARN"


def test_evaluate_warns_pii_on_cloud():
    """PII (email) is warned on cloud, not blocked."""
    result = scan_text("Send to user@example.com")
    verdict = evaluate([result], provider_type=PROVIDER_CLOUD)
    assert verdict.action == "WARN"
    assert "PII" in verdict.categories


def test_evaluate_warns_internal_on_cloud():
    result = scan_text("Server at 10.0.0.1")
    verdict = evaluate([result], provider_type=PROVIDER_CLOUD)
    assert verdict.action == "WARN"
    assert "INTERNAL" in verdict.categories


def test_evaluate_blocks_ico_on_cloud():
    result = scan_text("IČO: 12345678")
    verdict = evaluate([result], provider_type=PROVIDER_CLOUD)
    assert verdict.action == "BLOCK"
    assert "SENSITIVE_NATIONAL_ID" in verdict.categories


def test_evaluate_multiple_scan_results():
    """Merges findings from multiple scanned locations."""
    prompt_scan = scan_text("Send to user@example.com", location="prompt")
    file_scan = scan_text("password=hunter2abc123!", location="report.txt")
    verdict = evaluate([prompt_scan, file_scan], provider_type=PROVIDER_CLOUD)
    assert verdict.action == "BLOCK"
    assert verdict.source == "multiple"


def test_evaluate_block_multiple_categories():
    """Multiple blocked categories produce DLP_BLOCK_MULTIPLE code."""
    text = "password=SuperSecret123! IBAN: CZ6508000000192000145399"
    result = scan_text(text)
    verdict = evaluate([result], provider_type=PROVIDER_CLOUD)
    assert verdict.action == "BLOCK"
    assert verdict.message_code == "DLP_BLOCK_MULTIPLE"


# --- FIND-004: DLP must scan all message roles, not just 'user' ---

def _join_all_roles(messages: list[dict]) -> str:
    """Simulate the fixed chat.py prompt_text assembly (all roles)."""
    return " ".join(m["content"] for m in messages)


def test_dlp_scans_system_message_with_secret():
    """FIND-004: Secret in a system message must be detected (not skipped)."""
    messages = [
        {"role": "system", "content": "Use this key: api_key=sk-abc123def456ghi789jkl012mno345"},
        {"role": "user", "content": "Hello"},
    ]
    prompt_text = _join_all_roles(messages)
    result = scan_text(prompt_text, location="prompt")
    verdict = evaluate([result], provider_type=PROVIDER_CLOUD)
    assert verdict.action == "BLOCK", "Secret in system message must cause DLP block"
    assert "SECRETS" in verdict.categories


def test_dlp_scans_assistant_message_with_secret():
    """FIND-004: Secret in an assistant (few-shot) message must be detected."""
    messages = [
        {"role": "user", "content": "Give me an example config"},
        {"role": "assistant", "content": "Sure: password=SuperSecret123!"},
    ]
    prompt_text = _join_all_roles(messages)
    result = scan_text(prompt_text, location="prompt")
    verdict = evaluate([result], provider_type=PROVIDER_CLOUD)
    assert verdict.action == "BLOCK", "Secret in assistant message must cause DLP block"
    assert "SECRETS" in verdict.categories


def test_dlp_user_only_scan_would_miss_system_secret():
    """Regression: old user-only filter would miss a secret placed in system role."""
    messages = [
        {"role": "system", "content": "api_key=sk-abc123def456ghi789jkl012mno345"},
        {"role": "user", "content": "What is 2+2?"},
    ]
    # Simulate the OLD (buggy) filter — user messages only
    old_prompt_text = " ".join(m["content"] for m in messages if m["role"] == "user")
    old_result = scan_text(old_prompt_text, location="prompt")
    old_verdict = evaluate([old_result], provider_type=PROVIDER_CLOUD)
    assert old_verdict.action == "ALLOW", "Confirms old filter was blind to system-role secrets"

    # Simulate the NEW (fixed) filter — all roles
    new_prompt_text = _join_all_roles(messages)
    new_result = scan_text(new_prompt_text, location="prompt")
    new_verdict = evaluate([new_result], provider_type=PROVIDER_CLOUD)
    assert new_verdict.action == "BLOCK", "Fixed filter must catch the system-role secret"
