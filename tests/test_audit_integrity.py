"""Vlna 1 — audit rika pravdu.

Kazdy test tu existuje proto, ze puvodni kod delal opak a NIKDO to nepoznal:

* zapis auditu polykal vyjimku (`except Exception` + `logger.critical`, zadne
  `raise`), takze request prosel bez zaznamu;
* selhani HMAC ulozilo zaznam bez hashe, ktery verifikace filtruje pryc, takze
  mezera byla neviditelna;
* chybejici `AUDIT_HMAC_KEY` chain tise vypnul;
* vyjimka ve streamu propadla do uctovani, ktere nastavilo `status="success"`.

Testy jsou zamerne nad falesnou DB (zadna sluzba, zadna sit), aby byly
spustitelne i tam, kde suitu gateway spustit nelze.
"""

import unittest
from unittest.mock import patch

from app.audit.service import AuditContext, write_audit_record
from app.exceptions import AuditIntegrityError, AuditWriteError


class _Result:
    def __init__(self, value=None):
        self._value = value

    def scalar_one_or_none(self):
        return self._value


class FakeDB:
    """Minimalni async stub AsyncSession. Zaznamenava, co se s nim stalo."""

    def __init__(self, *, commit_fails=False, execute_fails=False, prev_hash=None):
        self.commit_fails = commit_fails
        self.execute_fails = execute_fails
        self.prev_hash = prev_hash
        self.added = []
        self.commits = 0
        self.rollbacks = 0

    def add(self, record):
        self.added.append(record)

    async def commit(self):
        self.commits += 1
        if self.commit_fails:
            raise RuntimeError("simulated commit failure")

    async def rollback(self):
        self.rollbacks += 1

    async def execute(self, *_args, **_kwargs):
        if self.execute_fails:
            raise RuntimeError("simulated advisory lock failure")
        return _Result(self.prev_hash)


def _ctx(request_id="req-synthetic-1", status="success"):
    return AuditContext(request_id=request_id, status=status, http_status=200, latency_ms=12)


class TestAuditWriteFailure(unittest.IsolatedAsyncioTestCase):
    async def test_commit_failure_raises_and_does_not_report_success(self):
        """1.1 — akce, kterou nelze zaznamenat, se nesmi vykazat jako uspesna."""
        db = FakeDB(commit_fails=True, prev_hash=None)
        with patch.dict("os.environ", {"AUDIT_HMAC_KEY": "synthetic-test-key"}):
            with self.assertRaises(AuditWriteError):
                await write_audit_record(_ctx(), db)
        self.assertEqual(db.rollbacks, 1, "selhani zapisu musi rollbacknout")

    async def test_commit_failure_fires_alert_for_non_mcp_path(self):
        """1.1 — alert se fire-uje pro KAZDOU cestu, ne jen pro MCP."""
        db = FakeDB(commit_fails=True)
        fired = []

        async def _fake_alert(name, payload):
            fired.append((name, payload.get("severity")))

        with patch.dict("os.environ", {"AUDIT_HMAC_KEY": "synthetic-test-key"}), \
             patch("app.alerting.service.fire_alert", _fake_alert):
            with self.assertRaises(AuditWriteError):
                await write_audit_record(_ctx(), db)
        self.assertEqual(fired, [("audit_write_failure", "critical")])


class TestAuditHashChain(unittest.IsolatedAsyncioTestCase):
    async def test_hash_failure_refuses_record_instead_of_storing_unhashed(self):
        """1.3 — zaznam bez hashe je pro verifikaci neviditelny, proto se neuklada."""
        db = FakeDB(execute_fails=True)
        with patch.dict("os.environ", {"AUDIT_HMAC_KEY": "synthetic-test-key"}):
            with self.assertRaises(AuditIntegrityError):
                await write_audit_record(_ctx(), db)
        self.assertEqual(db.commits, 0, "pri selhani hashe se nesmi commitovat")

    async def test_missing_key_is_refused_when_chain_required(self):
        """1.4 — fail-closed default: bez klice se zapis odmitne, chain se tise nevypina."""
        db = FakeDB()
        with patch.dict("os.environ", {}, clear=False) as _env:
            import os as _os
            _os.environ.pop("AUDIT_HMAC_KEY", None)
            with self.assertRaises(AuditIntegrityError):
                await write_audit_record(_ctx(), db)
        self.assertEqual(db.commits, 0)

    async def test_missing_key_is_allowed_only_by_explicit_opt_out(self):
        """1.4 — degradovany rezim smi existovat, ale jen vyslovnou konfiguraci."""
        db = FakeDB(prev_hash=None)

        class _S:
            audit_chain_required = False

        import os as _os
        _os.environ.pop("AUDIT_HMAC_KEY", None)
        with patch("app.audit.service.get_settings", lambda: _S()):
            await write_audit_record(_ctx(), db)
        self.assertEqual(db.commits, 1)
        self.assertIsNone(getattr(db.added[0], "record_hash", None),
                          "v degradovanem rezimu zaznam hash nenese a vykazuje se to")


if __name__ == "__main__":
    unittest.main()


class TestStreamAuditOutcome(unittest.TestCase):
    """1.2 — audit nesmi vykazat uspech u selhaneho streamu.

    Puvodni kod mel jen dve vetve (dlp_blocked / success), takze vyjimka ve
    streamu propadla do "success" a auditni zaznam lhal o vysledku.
    """

    def _call(self, **kw):
        from app.api.v1.chat import stream_audit_outcome
        return stream_audit_outcome(**kw)

    def test_stream_failure_is_not_success(self):
        status, http = self._call(stream_failed=True, dlp_blocked=False)
        self.assertNotEqual(status, "success", "selhany stream se nesmi vykazat jako uspech")
        self.assertEqual(status, "stream_error")
        self.assertEqual(http, 200, "hlavicky uz odesly, rozlisuje STAV")

    def test_stream_failure_wins_over_dlp_block(self):
        status, _ = self._call(stream_failed=True, dlp_blocked=True)
        self.assertEqual(status, "stream_error")

    def test_dlp_block_without_failure(self):
        status, http = self._call(stream_failed=False, dlp_blocked=True)
        self.assertEqual((status, http), ("dlp_block_stream", 200))

    def test_clean_stream_is_success(self):
        status, http = self._call(stream_failed=False, dlp_blocked=False)
        self.assertEqual((status, http), ("success", 200))
