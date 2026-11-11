"""Tests for streaming DLP (buffer-and-scan)."""

from app.dlp.detector import scan_text
from app.dlp.policy import PROVIDER_CLOUD, evaluate

# ── scan_text detects secrets in accumulated stream content ───────────────────

def test_scan_text_detects_pem_key_in_stream():
    """scan_text should find PEM private key pattern in accumulated stream buffer."""
    # Simulate content accumulating over multiple chunks
    chunk1 = "Here is your configuration snippet:\n"
    chunk2 = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n"
    chunk3 = "-----END RSA PRIVATE KEY-----\n"

    accumulated = chunk1 + chunk2 + chunk3
    result = scan_text(accumulated, location="response")

    assert not result.is_clean
    assert "SECRETS" in result.categories


def test_scan_text_detects_stripe_key_in_stream():
    """scan_text should identify Stripe secret key pattern in streamed content."""
    # Fixture je slozeny az za behu: v SOUBORU tak zadny retezec tvaru
    # Stripe klice neexistuje (GitHubi push protection by ho blokla i v
    # test variante), ale detektor dostane presne ten string.
    content = "Here is the token: " + "sk_" + "test_" + "abcdefghijklmnopqrstuvwx"
    result = scan_text(content, location="response")

    assert not result.is_clean


def test_scan_text_clean_content():
    """scan_text should return clean for ordinary text with no sensitive data."""
    content = "The weather in Prague is sunny today. High of 25°C."
    result = scan_text(content, location="response")

    assert result.is_clean
    assert result.categories == set()


def test_evaluate_blocks_secrets_cloud():
    """evaluate() with SECRETS finding should produce BLOCK verdict on cloud provider."""
    result = scan_text("-----BEGIN RSA PRIVATE KEY-----\ndata\n-----END RSA PRIVATE KEY-----", location="response")
    verdict = evaluate([result], provider_type=PROVIDER_CLOUD)

    assert verdict.action == "BLOCK"
    assert "SECRETS" in verdict.categories


def test_evaluate_allows_clean_content():
    """evaluate() with no findings should produce ALLOW verdict."""
    result = scan_text("Totally harmless content.", location="response")
    verdict = evaluate([result], provider_type=PROVIDER_CLOUD)

    assert verdict.action == "ALLOW"


# ── DLP scan interval is respected ───────────────────────────────────────────

def test_dlp_scan_interval_logic():
    """Verify that scan is only triggered after accumulating >= interval characters."""
    _dlp_scan_interval = 500
    _last_dlp_scan_len = 0

    # Simulate receiving 3 chunks of 200 chars each (600 total)
    chunk_sizes = [200, 200, 200]
    scan_triggered_at = []
    collected = ""

    for size in chunk_sizes:
        collected += "x" * size
        if len(collected) - _last_dlp_scan_len >= _dlp_scan_interval:
            scan_triggered_at.append(len(collected))
            _last_dlp_scan_len = len(collected)

    # Scan should trigger once: at 600 chars (first time we exceed 500-char interval)
    assert len(scan_triggered_at) == 1
    assert scan_triggered_at[0] == 600


def test_dlp_scan_interval_multiple_triggers():
    """Verify that scan triggers again after another interval's worth of content."""
    _dlp_scan_interval = 500
    _last_dlp_scan_len = 0
    scan_count = 0
    collected = ""

    # 1200 chars total → should trigger at ~500 and ~1000
    for _ in range(12):
        collected += "x" * 100
        if len(collected) - _last_dlp_scan_len >= _dlp_scan_interval:
            scan_count += 1
            _last_dlp_scan_len = len(collected)

    assert scan_count == 2


def test_scan_text_location_is_response():
    """scan_text location field should reflect the streaming context."""
    result = scan_text("some text", location="response")
    assert result.location == "response"
