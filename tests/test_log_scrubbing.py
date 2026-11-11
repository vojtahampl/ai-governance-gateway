"""Shape-stripping in operational logs (revalidation C7a/GDPR-01).

The docs claimed a processor that strips e-mail/secret shapes from logs;
it did not exist. Now it does — these tests pin the behavior the docs sell.
"""

import json
import logging

from app.observability.logging import StructuredJSONFormatter, scrub_value


def _format(msg, **extra):
    record = logging.LogRecord(
        name="test", level=logging.INFO, pathname=__file__, lineno=1,
        msg=msg, args=(), exc_info=None,
    )
    for key, value in extra.items():
        setattr(record, key, value)
    return json.loads(StructuredJSONFormatter().format(record))


def test_email_in_message_is_scrubbed():
    out = _format("role change requested by alice@example.com")
    assert "alice@example.com" not in json.dumps(out)
    assert "[email-redacted]" in out["message"]


def test_email_in_allowed_field_is_scrubbed():
    out = _format("config change", admin="dpo@example.com")
    assert out["admin"] == "[email-redacted]"


def test_secret_shapes_are_scrubbed():
    composed_stripe = "sk_" + "live_" + "abcdefghijklmnop"  # runtime-composed sample
    for sample in [composed_stripe, "sk-" + "a" * 20, "AKIA" + "A" * 16,
                   "ghp_" + "x" * 24]:
        assert scrub_value(f"token {sample} leaked") .count("[secret-redacted]") == 1, sample


def test_nested_structures_scrubbed():
    out = scrub_value({"changes": ["bob@example.org", {"k": "sk-" + "b" * 20}]})
    flat = json.dumps(out)
    assert "bob@example.org" not in flat and "[email-redacted]" in flat
    assert "[secret-redacted]" in flat


def test_non_pii_passes_untouched():
    out = _format("purge complete", table="audit_records", rows_deleted=7)
    assert out["table"] == "audit_records"
    assert out["rows_deleted"] == 7
