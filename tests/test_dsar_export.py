"""DSAR access export carries record-level data (GDPR Art. 15(3)), not just
counts — final-audit cluster 10 / GAP-GDPR-06 (previously untested)."""
import unittest
import uuid
from datetime import datetime, timezone

from app.api.v1.compliance.dsar import dsar_export_by_email
from app.audit.models import AuditRecord
from app.auth.sso import SSOUser
from app.conversations.models import Conversation
from app.usage.models import LlmUsageRecord

_TS = datetime(2026, 10, 1, 12, 0, tzinfo=timezone.utc)
_OP = SSOUser(email="admin@test.com", name="Admin", roles=["gateway_admin"])


class _Result:
    def __init__(self, rows):
        self._rows = rows

    def scalars(self):
        return self

    def all(self):
        return self._rows


class _DsarDB:
    """Returns rows by the table named in the query (dsar_export_by_email issues
    one select per model)."""

    def __init__(self, usage, audit, conv):
        self._by_table = [
            ("llm_usage_records", usage),
            ("audit_records", audit),
            ("conversations", conv),
        ]

    async def execute(self, statement, params=None):
        sql = str(statement).lower()
        for tbl, rows in self._by_table:
            if tbl in sql:
                return _Result(rows)
        return _Result([])


class TestDsarAccessRecords(unittest.IsolatedAsyncioTestCase):
    async def test_access_export_carries_records_not_just_counts(self):
        email = "subject@example.com"
        audit = AuditRecord(
            id=uuid.uuid4(), request_id="req-1", status="success", http_status=200,
            latency_ms=5, timestamp=_TS, user_email=email, model_requested="gpt-4o",
            use_case="demo", record_hash="h" * 64, prev_hash="p" * 64, hash_version=2,
        )
        usage = LlmUsageRecord(
            id=1, request_id="req-1", timestamp=_TS, provider="openai", model="gpt-4o",
            input_tokens=10, output_tokens=20, total_tokens=30, response_status="success",
            user_email=email,
        )
        conv = Conversation(
            id=uuid.uuid4(), user_email=email, title="chat", model="gpt-4o",
            messages=[{"role": "user", "content": "hello"}], message_count=1,
            created_at=_TS, updated_at=_TS,
        )
        db = _DsarDB(usage=[usage], audit=[audit], conv=[conv])

        result = await dsar_export_by_email(email=email, operator=_OP, db=db)

        audit_rec = result["audit_records"]["records"]
        self.assertEqual(len(audit_rec), 1)
        self.assertEqual(audit_rec[0]["user_email"], email)
        self.assertEqual(audit_rec[0]["use_case"], "demo")
        # integrity metadata is NOT part of the Art. 15(3) copy
        self.assertNotIn("record_hash", audit_rec[0])
        self.assertNotIn("prev_hash", audit_rec[0])
        self.assertNotIn("hash_version", audit_rec[0])

        self.assertEqual(result["usage_records"]["records"][0]["total_tokens"], 30)
        self.assertEqual(
            result["conversations"]["records"][0]["messages"],
            [{"role": "user", "content": "hello"}],
        )
        # the summary counts are still present (backward compatible)
        self.assertEqual(result["conversations"]["count"], 1)
        self.assertEqual(result["total_records"], 3)
