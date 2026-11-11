"""1.5-1.7 — retezec, ktery jde dolozit.

Proc kazdy test existuje:

* Kanonikal v1 vazal jen `client_id`, `status` a `prev_hash`. Zmena poctu
  tokenu, provideru, `http_status` nebo `user_email` retezec NEROZBILA — tamper
  evidence tedy platila pro tri pole, ne pro zaznam.
* `timestamp` se pri zapisu nepredaval (`server_default`), takze v okamziku
  vypoctu hashe byl None a do kanonikalu sel retezec "None". Verifikace
  dosazovala realne ulozene datum, takze hash NEMOHL nikdy odpovidat: funkce
  tamper evidence byla rozbita od zacatku a vykazovala se jako funkcni.
* Retence maze nejstarsi zaznamy a verifikace nemela zadnou kotvu, takze zacatek
  retezce po 90 dnech nebyl dolozitelny a byl k nerozeznani od smazani historie.
* `purge_log` existovala od migrace 021 a nikdo do ni nepsal — o prorezu tedy
  neexistoval zadny doklad.

Testy bezi nad falesnou DB (zadna sluzba, zadna sit).
"""

import logging
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from app.audit import anchors, chain
from app.audit.models import AuditChainAnchor, AuditRecord
from app.audit.service import AuditContext, write_audit_record

KEY = "synthetic-chain-key"


def _record(**kw):
    base = dict(
        id=uuid.UUID(int=7),
        timestamp=datetime(2026, 10, 17, 6, 30, tzinfo=timezone.utc),
        request_id="req-1",
        status="success",
        http_status=200,
        latency_ms=11,
        total_tokens=100,
        provider_used="anthropic",
        user_email="a@example.com",
    )
    base.update(kw)
    return AuditRecord(**base)


# ---------------------------------------------------------------- kanonikal


class TestCanonical(unittest.TestCase):
    def test_binds_timestamp(self):
        """Cas zaznamu je to nejpodstatnejsi, co ma byt tamper-evident."""
        a = chain.canonical_record(_record(), chain.GENESIS)
        b = chain.canonical_record(
            _record(timestamp=datetime(2026, 10, 17, 6, 31, tzinfo=timezone.utc)), chain.GENESIS
        )
        self.assertNotEqual(a, b)
        self.assertNotEqual(chain.digest(KEY, a), chain.digest(KEY, b))

    def test_covers_every_audited_field(self):
        """Zadne auditovane pole nesmi jit zmenit bez rozpadu hashe."""
        baseline = chain.digest(KEY, chain.canonical_record(_record(), chain.GENESIS))
        probes = {
            "status": "dlp_block",
            "http_status": 403,
            "total_tokens": 999999,
            "prompt_tokens": 5,
            "completion_tokens": 5,
            "provider_used": "openai",
            "model_requested": "other-model",
            "user_email": "attacker@example.com",
            "security_action": "allow",
            "security_risk_level": "low",
            "security_pattern_ids": ["x"],
            "data_region": "us",
            "latency_ms": 1,
            "request_id": "req-2",
            "use_case": "other",
            "key_prefix": "zzzzzzzz",
            "client_request_id": "c-2",
            "provider_request_id": "p-2",
            "mcp_server_id": "s-2",
            "mcp_tool_name": "t-2",
            "mcp_params_hash": "h" * 64,
            "mcp_result_status": "error",
        }
        for field, value in probes.items():
            with self.subTest(field=field):
                mutated = chain.digest(
                    KEY, chain.canonical_record(_record(**{field: value}), chain.GENESIS)
                )
                self.assertNotEqual(
                    baseline, mutated, f"zmena pole {field} nerozbila hash"
                )

    def test_all_v2_fields_are_actually_probed(self):
        """Hlidac predchoziho testu: kdyz se do modelu prida pole, musi se dostat
        i do kanonikalu — jinak by rozsireni auditu tise zuzilo tamper evidence."""
        probed = {
            "status", "http_status", "total_tokens", "prompt_tokens",
            "completion_tokens", "provider_used", "model_requested", "user_email",
            "security_action", "security_risk_level", "security_pattern_ids",
            "data_region", "latency_ms", "request_id", "use_case", "key_prefix",
            "client_request_id", "provider_request_id", "mcp_server_id",
            "mcp_tool_name", "mcp_params_hash", "mcp_result_status",
        }
        self.assertEqual(
            set(chain.V2_FIELDS) - probed, {"client_id"},
            "V2_FIELDS se zmenily, ale test_covers_every_audited_field je neproveruje",
        )

    def test_none_differs_from_empty_string(self):
        """Zretezeni pres | tyhle dva stavy slucuje; JSON ne."""
        self.assertNotEqual(
            chain.canonical_record(_record(use_case=None), chain.GENESIS),
            chain.canonical_record(_record(use_case=""), chain.GENESIS),
        )

    def test_timezone_stable(self):
        """Tentyz okamzik v jinem offsetu musi dat tentyz hash."""
        utc = _record(timestamp=datetime(2026, 10, 17, 8, 0, tzinfo=timezone.utc))
        prague = _record(
            timestamp=datetime(2026, 10, 17, 10, 0, tzinfo=timezone(timedelta(hours=2)))
        )
        self.assertEqual(
            chain.canonical_record(utc, chain.GENESIS),
            chain.canonical_record(prague, chain.GENESIS),
        )

    def test_version_cannot_be_downgraded_silently(self):
        """Verze je v kanonikalu, takze zmena hash_version rozbije hash."""
        canonical = chain.canonical_record(_record(), chain.GENESIS)
        self.assertTrue(canonical.startswith(f"[{chain.CHAIN_VERSION},"))

    def test_missing_hash_never_matches(self):
        self.assertFalse(chain.matches(KEY, "anything", None))
        self.assertFalse(chain.matches(KEY, "anything", ""))


# ---------------------------------------------------------------- zapis


class _Result:
    def __init__(self, value=None):
        self._value = value

    def scalar_one_or_none(self):
        return self._value


class FakeDB:
    """Falesna session, ktera napodobuje i server_default na timestamp."""

    def __init__(self, prev_hash=None):
        self.prev_hash = prev_hash
        self.added = []
        self.sql = []

    def add(self, record):
        self.added.append(record)

    async def commit(self):
        # Postgres by tu dosadil server_default. Pokud by zapis timestamp
        # nenastavoval sam, objevil by se az tady — tedy PO vypoctu hashe.
        for record in self.added:
            if getattr(record, "timestamp", None) is None:
                record.timestamp = datetime.now(timezone.utc)

    async def rollback(self):
        pass

    async def execute(self, statement, params=None):
        self.sql.append(str(statement))
        return _Result(self.prev_hash)


class TestWritePath(unittest.IsolatedAsyncioTestCase):
    async def test_written_hash_verifies_against_stored_record(self):
        """Jadro cele opravy: hash spocitany pri zapisu musi odpovidat zaznamu,
        jak je ulozeny. Driv neodpovidal, protoze timestamp byl pri vypoctu None."""
        db = FakeDB()
        with patch.dict("os.environ", {"AUDIT_HMAC_KEY": KEY}):
            await write_audit_record(
                AuditContext(request_id="req-x", status="success", http_status=200, latency_ms=9),
                db,
            )
        record = db.added[0]
        self.assertIsNotNone(record.record_hash)
        self.assertTrue(
            chain.matches(
                KEY, chain.canonical_record(record, record.prev_hash), record.record_hash
            ),
            "ulozeny hash neodpovida ulozenemu zaznamu — retezec by nebyl overitelny",
        )

    async def test_timestamp_is_set_before_hashing(self):
        db = FakeDB()
        with patch.dict("os.environ", {"AUDIT_HMAC_KEY": KEY}):
            await write_audit_record(
                AuditContext(request_id="req-y", status="success", http_status=200, latency_ms=9),
                db,
            )
        self.assertIsNotNone(db.added[0].timestamp)

    async def test_hash_version_is_recorded(self):
        db = FakeDB()
        with patch.dict("os.environ", {"AUDIT_HMAC_KEY": KEY}):
            await write_audit_record(
                AuditContext(request_id="req-z", status="success", http_status=200, latency_ms=9),
                db,
            )
        self.assertEqual(db.added[0].hash_version, chain.CHAIN_VERSION)

    async def test_predecessor_is_looked_up_by_chain_version(self):
        """Navazat v2 na v1 hash by znamenalo postavit overitelny retezec na
        neoveritelnem zaklade."""
        db = FakeDB()
        with patch.dict("os.environ", {"AUDIT_HMAC_KEY": KEY}):
            await write_audit_record(
                AuditContext(request_id="req-w", status="success", http_status=200, latency_ms=9),
                db,
            )
        self.assertTrue(
            any("hash_version" in s for s in db.sql),
            "predchudce se hleda bez filtru na verzi kanonikalu",
        )
        self.assertEqual(db.added[0].prev_hash, chain.GENESIS)


# ---------------------------------------------------------------- kotvy


class _Scalars:
    def __init__(self, rows):
        self._rows = rows

    def scalars(self):
        return self

    def all(self):
        return self._rows

    def scalar_one_or_none(self):
        return self._rows[-1] if self._rows else None


class AnchorDB:
    def __init__(self, rows=None):
        self.rows = rows or []
        self.added = []

    def add(self, anchor):
        self.added.append(anchor)
        self.rows.append(anchor)

    async def commit(self):
        pass

    async def rollback(self):
        pass

    async def execute(self, *_a, **_kw):
        return _Scalars(sorted(self.rows, key=lambda a: (a.created_at, a.id)))


def _anchor(boundary_hash="a" * 64, prev=chain.GENESIS, created=None, signed=True, **kw):
    a = AuditChainAnchor(
        id=kw.pop("id", uuid.uuid4()),
        created_at=created or datetime(2026, 10, 1, tzinfo=timezone.utc),
        kind=anchors.KIND_RETENTION_PURGE,
        boundary_hash=boundary_hash,
        boundary_timestamp=datetime(2026, 7, 1, tzinfo=timezone.utc),
        records_removed=10,
        note=kw.pop("note", None),
        prev_anchor_hash=prev,
    )
    if signed:
        a.anchor_hash = chain.digest(KEY, chain.canonical_anchor(a, prev))
    return a


class TestAnchors(unittest.IsolatedAsyncioTestCase):
    async def test_anchor_is_signed_and_chained(self):
        db = AnchorDB()
        with patch.dict("os.environ", {"AUDIT_HMAC_KEY": KEY}):
            a = await anchors.create_anchor(
                db, kind=anchors.KIND_RETENTION_PURGE, boundary_hash="b" * 64,
                boundary_timestamp=datetime(2026, 7, 1, tzinfo=timezone.utc), records_removed=3,
            )
        self.assertEqual(a.prev_anchor_hash, chain.GENESIS)
        self.assertTrue(chain.matches(KEY, chain.canonical_anchor(a, a.prev_anchor_hash), a.anchor_hash))
        state = await anchors.verify_anchor_chain(db, KEY)
        self.assertTrue(state["valid"])
        self.assertEqual(state["expected_start"], "b" * 64)

    async def test_tampered_anchor_is_detected(self):
        db = AnchorDB([_anchor()])
        db.rows[0].records_removed = 999  # prepsani poctu odriznutych zaznamu
        state = await anchors.verify_anchor_chain(db, KEY)
        self.assertFalse(state["valid"])
        self.assertIn("HMAC mismatch", state["message"])

    async def test_removed_anchor_breaks_linkage(self):
        """Kdyby kotvy netvorily retezec, stacilo by kotvu smazat."""
        first = _anchor(boundary_hash="1" * 64, created=datetime(2026, 8, 1, tzinfo=timezone.utc))
        second = _anchor(
            boundary_hash="2" * 64, prev=first.anchor_hash,
            created=datetime(2026, 9, 1, tzinfo=timezone.utc),
        )
        full = AnchorDB([first, second])
        self.assertTrue((await anchors.verify_anchor_chain(full, KEY))["valid"])

        without_first = AnchorDB([second])
        state = await anchors.verify_anchor_chain(without_first, KEY)
        self.assertFalse(state["valid"], "smazani kotvy proslo bez povsimnuti")

    async def test_unsigned_anchor_is_reported_unprovable(self):
        """Kotva bez klice se ulozi, ale nevykazuje se jako dolozena hranice."""
        db = AnchorDB()
        with patch.dict("os.environ", {}, clear=True):
            await anchors.create_anchor(
                db, kind=anchors.KIND_RETENTION_PURGE, boundary_hash="c" * 64,
                boundary_timestamp=None, records_removed=1,
            )
        self.assertIsNone(db.added[0].anchor_hash)
        state = await anchors.verify_anchor_chain(db, KEY)
        self.assertEqual(state["unprovable_anchors"], 1)


# ---------------------------------------------------------------- prorez


class PurgeDB:
    """Falesna session pro jeden prorezovy cyklus."""

    def __init__(self, boundary_hash="d" * 64, deleted=7):
        self.boundary_hash = boundary_hash
        self.deleted = deleted
        self.statements = []
        self.params = []
        self.added = []
        self.anchor_rows = []

    def add(self, obj):
        self.added.append(obj)
        self.anchor_rows.append(obj)

    async def commit(self):
        pass

    async def rollback(self):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_a):
        return False

    async def execute(self, statement, params=None):
        sql = str(statement)
        self.statements.append(sql)
        self.params.append(params)

        class _R:
            def __init__(self, rowcount=0, rows=None, first=None):
                self.rowcount = rowcount
                self._rows = rows or []
                self._first = first

            def all(self):
                return self._rows

            def first(self):
                return self._first

            def scalars(self):
                return self

            def scalar_one_or_none(self):
                return self._rows[-1] if self._rows else None

        if "system_config" in sql:
            return _R(rows=[])
        if sql.startswith("SELECT record_hash, timestamp FROM audit_records"):
            class _B:
                record_hash = self.boundary_hash
                timestamp = datetime(2026, 7, 1, tzinfo=timezone.utc)
            return _R(first=_B())
        if sql.strip().startswith("DELETE FROM audit_records"):
            return _R(rowcount=self.deleted)
        if sql.strip().startswith("DELETE"):
            return _R(rowcount=0)
        if "audit_chain_anchors" in sql:
            return _R(rows=list(self.anchor_rows))
        return _R(rowcount=0)


class TestPurgeAnchoring(unittest.IsolatedAsyncioTestCase):
    async def _cycle(self, db):
        from app.retention import purge

        class _S:
            audit_log_retention_days = 90

        async def _no_alert(*_a, **_kw):
            return None

        with patch.object(purge, "get_settings", lambda: _S()), \
             patch.object(purge, "get_session_factory", lambda: (lambda: db)), \
             patch("app.alerting.service.fire_alert", _no_alert), \
             patch.dict("os.environ", {"AUDIT_HMAC_KEY": KEY}):
            await purge._run_purge_cycle()

    async def test_purge_anchors_the_boundary_hash(self):
        """Prorez musi nechat doklad, na cem prezivsi retezec legitimne zacina."""
        db = PurgeDB(boundary_hash="d" * 64, deleted=7)
        await self._cycle(db)
        written = [o for o in db.added if isinstance(o, AuditChainAnchor)]
        self.assertEqual(len(written), 1, "prorez auditu nezalozil kotvu")
        self.assertEqual(written[0].boundary_hash, "d" * 64)
        self.assertEqual(written[0].records_removed, 7)
        self.assertIsNotNone(written[0].anchor_hash)

    async def test_no_anchor_when_nothing_was_purged(self):
        db = PurgeDB(deleted=0)
        await self._cycle(db)
        self.assertEqual([o for o in db.added if isinstance(o, AuditChainAnchor)], [])

    async def test_unhashed_boundary_is_marked_unprovable(self):
        db = PurgeDB(boundary_hash=None, deleted=4)
        await self._cycle(db)
        anchor = [o for o in db.added if isinstance(o, AuditChainAnchor)][0]
        self.assertIsNone(anchor.boundary_hash)
        self.assertIn("not provable", anchor.note or "")

    async def test_cutoff_is_frozen_and_bound_not_interpolated(self):
        """Drive se hranice pocitala v kazde davce znovu z CURRENT_TIMESTAMP, takze
        se behem prorezu posouvala a kotva by neodpovidala smazanemu segmentu."""
        db = PurgeDB()
        await self._cycle(db)
        deletes = [s for s in db.statements if s.strip().startswith("DELETE FROM")]
        self.assertTrue(deletes)
        for sql in deletes:
            self.assertNotIn("CURRENT_TIMESTAMP", sql)
            self.assertIn(":cutoff", sql)

    async def test_purge_writes_purge_log(self):
        """purge_log existuje od migrace 021 a nikdo do ni nepsal."""
        db = PurgeDB(deleted=7)
        await self._cycle(db)
        self.assertTrue(
            any("INSERT INTO purge_log" in s for s in db.statements),
            "o prorezu nezustal zadny doklad",
        )

    async def test_anchor_write_failure_is_loud(self):
        """Kotvu uz nelze dopsat zpetne, takze selhani musi byt aspon hlasite."""
        db = PurgeDB(deleted=5)

        async def _boom(*_a, **_kw):
            raise RuntimeError("simulated anchor failure")

        with patch.object(anchors, "create_anchor", _boom):
            with self.assertLogs("app.retention.purge", level=logging.CRITICAL) as logs:
                await self._cycle(db)
        self.assertTrue(any("unprovable" in m for m in logs.output))


# ---------------------------------------------------------------- verifikace


class VerifyDB:
    """Falesna session pro verify_hash_chain. Rozlisuje dotazy podle SQL."""

    def __init__(self, records=None, anchor_rows=None, unhashed=0):
        self.records = records or []
        self.anchor_rows = anchor_rows or []
        self.unhashed = unhashed

    async def execute(self, statement, params=None):
        sql = str(statement)
        outer = self

        class _R:
            def __init__(self, rows=None, scalar=None):
                self._rows = rows or []
                self._scalar = scalar

            def scalars(self):
                return self

            def all(self):
                return self._rows

            def scalar_one(self):
                return self._scalar

            def scalar_one_or_none(self):
                return self._rows[-1] if self._rows else None

        if "audit_chain_anchors" in sql:
            return _R(rows=sorted(outer.anchor_rows, key=lambda a: (a.created_at, a.id)))
        if "count(" in sql.lower():
            if "coalesce" in sql.lower():
                return _R(scalar=sum(
                    1 for r in outer.records
                    if r.record_hash and (r.hash_version or 1) < chain.CHAIN_VERSION
                ))
            return _R(scalar=outer.unhashed)
        return _R(rows=[
            r for r in outer.records
            if r.record_hash and r.hash_version == chain.CHAIN_VERSION
        ])


def _chained(count=3, start_prev=chain.GENESIS):
    """Vyrobi radne zahashovany retezec v2."""
    out = []
    prev = start_prev
    for i in range(count):
        r = _record(
            id=uuid.UUID(int=100 + i),
            request_id=f"req-{i}",
            timestamp=datetime(2026, 10, 1, 12, i, tzinfo=timezone.utc),
        )
        r.hash_version = chain.CHAIN_VERSION
        r.prev_hash = prev
        r.record_hash = chain.digest(KEY, chain.canonical_record(r, prev))
        prev = r.record_hash
        out.append(r)
    return out


class TestVerifyEndpoint(unittest.IsolatedAsyncioTestCase):
    async def _verify(self, db):
        from app.api.v1.compliance.operations import verify_hash_chain

        with patch.dict("os.environ", {"AUDIT_HMAC_KEY": KEY}):
            return await verify_hash_chain(limit=1000, operator=None, db=db)

    async def test_clean_chain_without_external_anchor_reports_the_gap(self):
        """Vnitrne konzistentni retezec bez externi kotvy neni "vse v poradku":
        kdo ma zapis do DB i HMAC klic, prepise zaznamy i kotvy a prepocita hashe."""
        result = await self._verify(VerifyDB(records=_chained(3)))
        self.assertTrue(result["valid"])
        self.assertEqual(result["records_checked"], 3)
        self.assertTrue(result["coverage_gap"])
        self.assertFalse(result["external_anchor"]["anchored"])

    async def test_clean_chain_with_agreeing_checkpoint_has_no_gap(self):
        records = _chained(3)
        anchored = {
            "anchored": True, "agrees": True, "sink": "file",
            "independent_of_host": False, "message": "ok",
        }
        from app.audit import verification

        async def _state(_db):
            return anchored

        with patch.object(verification, "_external_anchor_state", _state):
            result = await self._verify(VerifyDB(records=records))
        self.assertTrue(result["valid"])
        self.assertNotIn("coverage_gap", result)

    async def test_disagreeing_checkpoint_makes_the_chain_invalid(self):
        """Nesouhlas s externim checkpointem neni mezera v pokryti, je to nalez."""
        from app.audit import verification

        async def _state(_db):
            return {
                "anchored": True, "agrees": False, "sink": "file",
                "message": "record abc has a different hash than the checkpoint recorded",
            }

        with patch.object(verification, "_external_anchor_state", _state):
            result = await self._verify(VerifyDB(records=_chained(3)))
        self.assertFalse(result["valid"])
        self.assertIn("DISAGREES", result["message"])

    async def test_detects_change_in_field_v1_did_not_cover(self):
        """1.6 — pod kanonikalem v1 byla zmena poctu tokenu neviditelna."""
        records = _chained(3)
        records[1].total_tokens = 999999
        result = await self._verify(VerifyDB(records=records))
        self.assertFalse(result["valid"])
        self.assertEqual(result["first_tampered_id"], str(records[1].id))

    async def test_detects_changed_timestamp(self):
        """1.7 — kanonikal v1 timestamp nevazal vubec."""
        records = _chained(3)
        records[2].timestamp = datetime(2020, 1, 1, tzinfo=timezone.utc)
        result = await self._verify(VerifyDB(records=records))
        self.assertFalse(result["valid"])

    async def test_v1_records_are_unverifiable_not_valid(self):
        """Zaznamy hashovane v1 se nesmi vykazat jako overene ani jako poskozene."""
        legacy = _record(id=uuid.UUID(int=5))
        legacy.hash_version = 1
        legacy.record_hash = "f" * 64
        legacy.prev_hash = chain.GENESIS
        result = await self._verify(VerifyDB(records=[legacy]))
        self.assertIsNone(result["valid"])
        self.assertFalse(result["verifiable"])
        self.assertEqual(result["legacy_v1_records"], 1)

    async def test_mixed_chain_reports_legacy_as_gap(self):
        records = _chained(2)
        legacy = _record(id=uuid.UUID(int=6))
        legacy.hash_version = 1
        legacy.record_hash = "f" * 64
        result = await self._verify(VerifyDB(records=records + [legacy]))
        self.assertTrue(result["valid"])
        self.assertTrue(result["coverage_gap"])
        self.assertEqual(result["legacy_v1_records"], 1)
        self.assertIn("v1", result["message"])

    async def test_unhashed_records_reported_as_gap(self):
        result = await self._verify(VerifyDB(records=_chained(2), unhashed=4))
        self.assertTrue(result["valid"])
        self.assertTrue(result["coverage_gap"])
        self.assertEqual(result["unhashed_records"], 4)

    async def test_anchored_start_is_accepted(self):
        """1.5 — po prorezu retezec legitimne nezacina genesis."""
        boundary = "e" * 64
        records = _chained(3, start_prev=boundary)
        anchor = _anchor(boundary_hash=boundary)
        result = await self._verify(VerifyDB(records=records, anchor_rows=[anchor]))
        self.assertTrue(result["valid"], result.get("message"))
        self.assertTrue(result["chain_start_provable"])
        self.assertEqual(result["records_checked"], 3)

    async def test_unanchored_nongenesis_start_is_rejected(self):
        """Bez kotvy je odriznuty zacatek k nerozeznani od smazane historie."""
        records = _chained(3, start_prev="e" * 64)
        result = await self._verify(VerifyDB(records=records))
        self.assertFalse(result["valid"])
        self.assertEqual(result["records_checked"], 0)

    async def test_broken_anchor_chain_invalidates_result(self):
        """Smazana kotva nesmi projit jako platny vysledek."""
        first = _anchor(boundary_hash="1" * 64, created=datetime(2026, 8, 1, tzinfo=timezone.utc))
        second = _anchor(
            boundary_hash="2" * 64, prev=first.anchor_hash,
            created=datetime(2026, 9, 1, tzinfo=timezone.utc),
        )
        records = _chained(2, start_prev="2" * 64)
        result = await self._verify(VerifyDB(records=records, anchor_rows=[second]))
        self.assertFalse(result["valid"])
        self.assertIn("Anchor chain broken", result["message"])

    async def test_anchor_without_boundary_flags_unprovable_start(self):
        anchor = _anchor(boundary_hash=None, note="boundary record carried no hash")
        records = _chained(2, start_prev="e" * 64)
        result = await self._verify(VerifyDB(records=records, anchor_rows=[anchor]))
        self.assertTrue(result["valid"])
        self.assertFalse(result["chain_start_provable"])
        self.assertTrue(result["coverage_gap"])
        self.assertIn("not provable", result["message"])

    async def test_empty_chain_is_not_valid(self):
        result = await self._verify(VerifyDB(records=[]))
        self.assertIsNone(result["valid"])
        self.assertFalse(result["verifiable"])


# ---------------------------------------------------------------- externi kotva


class _CheckpointDB:
    """Falesna session pro build_checkpoint / compare_with_chain."""

    def __init__(self, records=None, anchors=None, count=None):
        self.records = records or []
        self.anchors = anchors or []
        self._count = count

    async def execute(self, statement, params=None):
        sql = str(statement).lower()
        outer = self
        # Hodnota u `where id == X` je zakompilovana ve statementu, nikoli
        # v `params` — falesna session ji proto cte z bind parametru.
        bound: dict = {}
        try:
            bound = dict(statement.compile().params)
        except Exception:
            bound = dict(params or {})

        class _R:
            def scalars(self):
                return self

            def all(self):
                if "audit_chain_anchors" in sql:
                    return [a.boundary_hash for a in outer.anchors]
                return []

            def scalar_one(self):
                if "audit_chain_anchors" in sql:
                    return len(outer.anchors)
                return outer._count if outer._count is not None else len(outer.records)

            def scalar_one_or_none(self):
                if "audit_chain_anchors" in sql:
                    return outer.anchors[-1] if outer.anchors else None
                wanted = bound.get("id_1")
                if wanted is not None:
                    for record in outer.records:
                        if str(record.id) == str(wanted):
                            return record
                    return None
                return outer.records[-1] if outer.records else None

        return _R()


class TestCheckpointSignature(unittest.TestCase):
    def _cp(self, **kw):
        from app.audit.checkpoint import Checkpoint

        base = dict(
            created_at="2026-10-17T12:00:00+00:00",
            chain_version=2,
            record_count=10,
            last_record_id=str(uuid.UUID(int=3)),
            last_record_hash="a" * 64,
            last_record_timestamp="2026-10-17T11:59:00+00:00",
            anchor_count=1,
            last_anchor_hash="b" * 64,
        )
        base.update(kw)
        return Checkpoint(**base)

    def test_signature_verifies(self):
        from app.audit.chain import digest
        from app.audit.checkpoint import signature_valid

        cp = self._cp()
        signed = type(cp)(**{**cp.__dict__, "signature": digest(KEY, cp.canonical())})
        self.assertTrue(signature_valid(signed, KEY))

    def test_altered_checkpoint_fails_signature(self):
        from app.audit.chain import digest
        from app.audit.checkpoint import signature_valid

        cp = self._cp()
        signed = type(cp)(**{**cp.__dict__, "signature": digest(KEY, cp.canonical())})
        tampered = type(cp)(**{**signed.__dict__, "record_count": 9})
        self.assertFalse(signature_valid(tampered, KEY))

    def test_unsigned_checkpoint_never_validates(self):
        from app.audit.checkpoint import signature_valid

        self.assertFalse(signature_valid(self._cp(), KEY))

    def test_signature_uses_a_separate_key(self):
        """Kdyby byl klic checkpointu tyz jako klic retezce, kompromitace jednoho
        by umoznila podvrhnout oboji."""
        import inspect

        from app.audit import checkpoint as cp_mod

        source = inspect.getsource(cp_mod)
        self.assertIn("AUDIT_CHECKPOINT_KEY", source)
        self.assertNotIn('os.environ.get("AUDIT_HMAC_KEY"', source)


class TestCheckpointFileSink(unittest.TestCase):
    def setUp(self):
        import shutil
        import tempfile

        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.path = str(self.dir / "cp.jsonl")

    def _cp(self, count):
        from app.audit.checkpoint import Checkpoint

        return Checkpoint(
            created_at=f"2026-10-17T12:{count:02d}:00+00:00",
            chain_version=2, record_count=count,
            last_record_id=str(uuid.UUID(int=count)), last_record_hash=f"{count:064d}",
            last_record_timestamp=None, anchor_count=0, last_anchor_hash=None,
        )

    def test_append_only_keeps_history(self):
        """Zapis nesmi prepsat predchozi checkpointy."""
        from app.audit.checkpoint import append_to_file

        for n in (1, 2, 3):
            append_to_file(self._cp(n), self.path)
        self.assertEqual(len(Path(self.path).read_text().strip().split("\n")), 3)

    def test_read_returns_the_last_checkpoint(self):
        from app.audit.checkpoint import append_to_file, read_last_from_file

        for n in (1, 2, 3):
            append_to_file(self._cp(n), self.path)
        last = read_last_from_file(self.path)
        self.assertEqual(last.record_count, 3)

    def test_missing_file_is_none_not_error(self):
        from app.audit.checkpoint import read_last_from_file

        self.assertIsNone(read_last_from_file(str(self.dir / "neexistuje.jsonl")))

    def test_corrupt_line_is_skipped_not_fatal(self):
        from app.audit.checkpoint import append_to_file, read_last_from_file

        append_to_file(self._cp(1), self.path)
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write("{neni json\n")
        self.assertEqual(read_last_from_file(self.path).record_count, 1)


class TestCheckpointComparison(unittest.IsolatedAsyncioTestCase):
    def _record(self, index, hash_value):
        record = AuditRecord(
            id=uuid.UUID(int=index), request_id=f"req-{index}", status="success",
            http_status=200, latency_ms=1,
        )
        record.record_hash = hash_value
        record.hash_version = chain.CHAIN_VERSION
        return record

    def _cp(self, **kw):
        from app.audit.checkpoint import Checkpoint

        base = dict(
            created_at="2026-10-17T12:00:00+00:00", chain_version=2, record_count=2,
            last_record_id=str(uuid.UUID(int=2)), last_record_hash="c" * 64,
            last_record_timestamp=None, anchor_count=0, last_anchor_hash=None,
        )
        base.update(kw)
        return Checkpoint(**base)

    async def test_matching_state_agrees(self):
        from app.audit.checkpoint import compare_with_chain

        db = _CheckpointDB(records=[self._record(1, "b" * 64), self._record(2, "c" * 64)])
        with patch.dict("os.environ", {}, clear=True):
            state = await compare_with_chain(db, self._cp())
        self.assertTrue(state["agrees"])

    async def test_rewritten_hash_is_detected(self):
        """Tohle je ten scenar, ktery sam HMAC retezec odhalit NEUMI, kdyz utocnik
        ma klic: prepsana historie se prepocita jako vnitrne platna."""
        from app.audit.checkpoint import compare_with_chain

        db = _CheckpointDB(records=[self._record(1, "b" * 64), self._record(2, "9" * 64)])
        with patch.dict("os.environ", {}, clear=True):
            state = await compare_with_chain(db, self._cp())
        self.assertFalse(state["agrees"])
        self.assertIn("rewritten", state["message"])

    async def test_disappeared_records_are_detected(self):
        from app.audit.checkpoint import compare_with_chain

        db = _CheckpointDB(records=[self._record(2, "c" * 64)], count=1)
        with patch.dict("os.environ", {}, clear=True):
            state = await compare_with_chain(db, self._cp(record_count=5))
        self.assertFalse(state["agrees"])
        self.assertIn("disappeared", state["message"])

    async def test_pruned_record_covered_by_anchor_agrees(self):
        """Zaznam muze legitimne chybet, kdyz ho odrizla retence — pak to musi
        krýt kotva se stejnou hranici."""
        from app.audit.checkpoint import compare_with_chain

        db = _CheckpointDB(records=[], anchors=[_anchor(boundary_hash="c" * 64)], count=0)
        with patch.dict("os.environ", {}, clear=True):
            state = await compare_with_chain(db, self._cp())
        self.assertTrue(state["agrees"])
        self.assertFalse(state["last_record_present"])
        self.assertTrue(state["covered_by_anchor"])

    async def test_pruned_record_without_anchor_is_detected(self):
        from app.audit.checkpoint import compare_with_chain

        db = _CheckpointDB(records=[], anchors=[], count=0)
        with patch.dict("os.environ", {}, clear=True):
            state = await compare_with_chain(db, self._cp())
        self.assertFalse(state["agrees"])
        self.assertIn("NO anchor", state["message"])

    async def test_tampered_checkpoint_is_rejected_before_comparison(self):
        from app.audit.checkpoint import compare_with_chain

        cp = self._cp()
        forged = type(cp)(**{**cp.__dict__, "signature": "0" * 64})
        db = _CheckpointDB(records=[self._record(2, "c" * 64)])
        with patch.dict("os.environ", {"AUDIT_CHECKPOINT_KEY": KEY}):
            state = await compare_with_chain(db, forged)
        self.assertFalse(state["agrees"])
        self.assertIn("signature does not verify", state["message"])


class _BatchingDB:
    """Serves a hashed v2 chain in keyset-ordered chunks so verify_chain's
    pagination is actually exercised: proves the walk is not capped at one
    batch. Anchor/count queries answer empty/zero; the records query returns
    the next chunk and advances an internal cursor."""

    def __init__(self, records, chunk):
        self._records = records
        self._chunk = chunk
        self._offset = 0

    async def execute(self, statement, params=None):
        sql = str(statement)

        class _R:
            def __init__(self, rows=None, scalar=None):
                self._rows = rows or []
                self._scalar = scalar

            def scalars(self):
                return self

            def all(self):
                return self._rows

            def scalar_one(self):
                return self._scalar

            def scalar_one_or_none(self):
                return self._rows[-1] if self._rows else None

        if "audit_chain_anchors" in sql:
            return _R(rows=[])
        if "count(" in sql.lower():
            return _R(scalar=0)
        batch = self._records[self._offset:self._offset + self._chunk]
        self._offset += len(batch)
        return _R(rows=batch)


class TestVerifyBatching(unittest.IsolatedAsyncioTestCase):
    async def test_verify_walks_whole_chain_in_batches(self):
        """A chain longer than one batch is verified end-to-end, not capped at
        `limit` records (final-audit cluster 9)."""
        from unittest.mock import AsyncMock

        from app.audit import verification

        records = _chained(25)  # longer than the batch below
        db = _BatchingDB(records, chunk=5)
        with patch(
            "app.audit.verification._external_anchor_state",
            AsyncMock(return_value={"anchored": False, "message": "disabled"}),
        ):
            result = await verification.verify_chain(db, KEY, limit=5)

        self.assertTrue(result["valid"])
        self.assertEqual(result["records_checked"], 25)  # all 25, not 5
        self.assertFalse(result["has_more"])

    async def test_verify_detects_tamper_in_a_later_batch(self):
        """Tamper beyond the first batch is still caught (cursor carries the
        linkage across batch boundaries)."""
        from unittest.mock import AsyncMock

        from app.audit import verification

        records = _chained(25)
        records[17].record_hash = "deadbeef" * 8  # corrupt a record in batch 4
        db = _BatchingDB(records, chunk=5)
        with patch(
            "app.audit.verification._external_anchor_state",
            AsyncMock(return_value={"anchored": False, "message": "disabled"}),
        ):
            result = await verification.verify_chain(db, KEY, limit=5)

        self.assertFalse(result["valid"])
        self.assertEqual(result["first_tampered_id"], str(records[17].id))
