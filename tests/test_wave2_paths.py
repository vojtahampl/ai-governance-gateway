"""Vlna 2 — kontroly pokryvaji VSECHNY cesty, ne jen jednu.

Spolecny vzorec vsech polozek: kontrola existovala, ale nekryla jednu z cest,
takze se dala obejit tim, ze se pouzije druha. Testy proto merí, ze tatáz
kontrola plati na obou cestach.

Stdlib only, zadna sluzba ani sit.
"""

import unittest
from unittest.mock import patch

from app.api.v1.chat import (
    MAX_MESSAGES_PER_REQUEST,
    MAX_PROMPT_CHARS,
    ChatRequest,
    stream_audit_outcome,
)
from app.exceptions import RateLimitError
from app.rate_limiter.service import (
    DEFAULT_COMPLETION_ESTIMATE,
    TpdReservation,
    estimate_request_tokens,
)


class _Msg:
    def __init__(self, content, role="user"):
        self.content = content
        self.role = role


# ----------------------------------------------------- 2.1 stream DLP


class TestStreamDlpUsesManagedRules(unittest.IsolatedAsyncioTestCase):
    async def test_stream_scan_goes_through_db_backed_rules(self):
        """Vstup se skenoval DB-backed variantou, stream env fallbackem, takze
        pravidlo zalozene v adminu na streamovanou odpoved nedosahlo."""
        from app.api.v1 import chat

        seen = {}

        async def _fake_scan(text, location="prompt", *, db):
            seen["scan_db"] = db
            seen["location"] = location

            class _S:
                findings = []
            return _S()

        async def _fake_eval(results, provider_type="cloud", *, db):
            seen["eval_db"] = db
            seen["provider_type"] = provider_type

            class _V:
                action = "ALLOW"
                categories = []
            return _V()

        sentinel = object()
        with patch("app.dlp.detector.scan_text_async", _fake_scan), \
             patch("app.dlp.policy.evaluate_async", _fake_eval):
            await chat._scan_stream_dlp("some text", "cloud", sentinel)

        self.assertIs(seen["scan_db"], sentinel, "sken streamu nedostal DB session")
        self.assertIs(seen["eval_db"], sentinel, "policy streamu nedostala DB session")
        self.assertEqual(seen["location"], "response")


class TestStreamAuditOutcome(unittest.TestCase):
    def test_post_delivery_detection_is_not_success(self):
        """Nalez po doruceni nesmi skoncit jako `success` — obsah uz je u klienta."""
        status, code = stream_audit_outcome(
            stream_failed=False, dlp_blocked=False, dlp_detected_after_delivery=True
        )
        self.assertEqual(status, "dlp_detect_after_delivery")
        self.assertEqual(code, 200)

    def test_post_delivery_detection_is_not_reported_as_block(self):
        """A nesmi se vykazat jako blokace — nic se nezablokovalo."""
        status, _ = stream_audit_outcome(
            stream_failed=False, dlp_blocked=False, dlp_detected_after_delivery=True
        )
        self.assertNotEqual(status, "dlp_block_stream")

    def test_real_block_wins_over_post_delivery(self):
        status, _ = stream_audit_outcome(
            stream_failed=False, dlp_blocked=True, dlp_detected_after_delivery=True
        )
        self.assertEqual(status, "dlp_block_stream")

    def test_stream_failure_still_wins(self):
        status, _ = stream_audit_outcome(
            stream_failed=True, dlp_blocked=True, dlp_detected_after_delivery=True
        )
        self.assertEqual(status, "stream_error")

    def test_clean_stream_is_success(self):
        self.assertEqual(
            stream_audit_outcome(stream_failed=False, dlp_blocked=False)[0], "success"
        )


# ----------------------------------------------------- 2.2 obsahova cesta


class TestAdminContentPath(unittest.IsolatedAsyncioTestCase):
    def test_admin_module_writes_audit(self):
        """V celem modulu bylo pred opravou nula vyskytu slova "audit", pritom
        uklada obsah konverzaci."""
        import inspect

        from app.api.v1 import admin

        source = inspect.getsource(admin)
        self.assertIn("write_audit_record", source)

    async def test_admin_dlp_uses_managed_rules(self):
        from app.api.v1 import admin

        seen = {}

        async def _fake_scan(text, location="prompt", *, db):
            seen.setdefault("dbs", []).append(db)

            class _S:
                findings = []
            return _S()

        async def _fake_eval(results, provider_type="cloud", *, db):
            seen["eval_db"] = db

            class _V:
                action = "ALLOW"
                categories = []
                message_code = "ok"
                source = "prompt"
            return _V()

        sentinel = object()
        with patch("app.dlp.detector.scan_text_async", _fake_scan), \
             patch("app.dlp.policy.evaluate_async", _fake_eval):
            await admin._run_dlp_scan([_Msg("hello")], [], "cloud", "req-1", sentinel)

        self.assertEqual(seen["dbs"], [sentinel])
        self.assertIs(seen["eval_db"], sentinel)


# ----------------------------------------------------- 2.4 SSRF u webhooku


class TestWebhookSsrf(unittest.IsolatedAsyncioTestCase):
    def test_config_time_validation_rejects_private_target(self):
        from fastapi import HTTPException

        from app.api.v1.admin_alerting import _validate_webhook_target

        class _S:
            alerting_allow_private_webhook = False

        with patch("app.config.settings.get_settings", lambda: _S()):
            with self.assertRaises(HTTPException) as ctx:
                _validate_webhook_target("https://169.254.169.254/latest/meta-data/")
        self.assertEqual(ctx.exception.status_code, 422)

    def test_config_time_validation_allows_public_target(self):
        from app.api.v1.admin_alerting import _validate_webhook_target

        class _S:
            alerting_allow_private_webhook = False

        with patch("app.config.settings.get_settings", lambda: _S()):
            _validate_webhook_target("https://siem.example.com/hook")

    def test_explicit_opt_out_allows_internal_collector(self):
        """Interni SIEM na privatni adrese se povoluje vedome, ne mlcky."""
        from app.api.v1.admin_alerting import _validate_webhook_target

        class _S:
            alerting_allow_private_webhook = True

        with patch("app.config.settings.get_settings", lambda: _S()):
            _validate_webhook_target("https://10.0.0.5/hook")

    def test_default_is_fail_closed(self):
        from app.config.settings import Settings

        self.assertIs(
            Settings.model_fields["alerting_allow_private_webhook"].default, False
        )


# ----------------------------------------------------- 2.5 stropy a rezervace


class _FakeRedis:
    def __init__(self, start=0, fail=False):
        self.value = start
        self.fail = fail
        self.expires = None

    async def incrby(self, _key, amount):
        if self.fail:
            raise RuntimeError("redis down")
        self.value += amount
        return self.value

    async def expire(self, _key, ttl):
        self.expires = ttl

    async def get(self, _key):
        return str(self.value)


class TestTokenEstimate(unittest.TestCase):
    def test_estimate_counts_prompt_and_completion(self):
        est = estimate_request_tokens([_Msg("x" * 400)], max_tokens=100)
        self.assertEqual(est, 100 + 100)

    def test_estimate_uses_default_when_max_tokens_absent(self):
        est = estimate_request_tokens([_Msg("x" * 40)], None)
        self.assertEqual(est, 10 + DEFAULT_COMPLETION_ESTIMATE)


class TestTpdReservation(unittest.IsolatedAsyncioTestCase):
    def _patches(self, redis, limit=1000, fail_mode="open"):
        class _S:
            rate_limit_fail_mode = fail_mode
            rate_limit_tpd_warn_threshold = 0.8

        async def _limits(_client_id, _tier):
            return (60, limit)

        return (
            patch("app.rate_limiter.service.get_redis", lambda: redis),
            patch("app.rate_limiter.service.get_settings", lambda: _S()),
            patch("app.rate_limiter.service._get_effective_limits", _limits),
            patch("app.alerting.service.fire_alert", self._noop),
        )

    @staticmethod
    async def _noop(*_a, **_kw):
        return None

    async def _with(self, redis, fn, **kw):
        ps = self._patches(redis, **kw)
        for p in ps:
            p.start()
        try:
            return await fn()
        finally:
            for p in ps:
                p.stop()

    async def test_reservation_counts_before_the_call(self):
        """Jadro 2.5: rozpocet se krati PRED volanim, jinak soubezne pozadavky
        projdou kontrolou nad tymtez stavem."""
        redis = _FakeRedis()
        r = TpdReservation("client-1", 300)
        await self._with(redis, lambda: r.reserve("standard"))
        self.assertEqual(redis.value, 300)
        self.assertEqual(r.reserved, 300)

    async def test_concurrent_reservations_cannot_both_fit(self):
        """Dve rezervace po 600 pri limitu 1000: druha musi byt odmitnuta."""
        redis = _FakeRedis()
        first = TpdReservation("client-1", 600)
        second = TpdReservation("client-1", 600)
        await self._with(redis, lambda: first.reserve("standard"))
        with self.assertRaises(RateLimitError):
            await self._with(redis, lambda: second.reserve("standard"))
        # Odmitnuta rezervace nesmi rozpocet krátit
        self.assertEqual(redis.value, 600)

    async def test_settle_corrects_to_actual_usage(self):
        redis = _FakeRedis()
        r = TpdReservation("client-1", 300)
        await self._with(redis, lambda: r.reserve("standard"))
        await self._with(redis, lambda: r.settle(120))
        self.assertEqual(redis.value, 120)

    async def test_settle_upwards_when_actual_exceeds_estimate(self):
        redis = _FakeRedis()
        r = TpdReservation("client-1", 300)
        await self._with(redis, lambda: r.reserve("standard"))
        await self._with(redis, lambda: r.settle(900))
        self.assertEqual(redis.value, 900)

    async def test_release_returns_whole_reservation(self):
        redis = _FakeRedis()
        r = TpdReservation("client-1", 300)
        await self._with(redis, lambda: r.reserve("standard"))
        await self._with(redis, lambda: r.release())
        self.assertEqual(redis.value, 0)

    async def test_settle_is_idempotent(self):
        """Dvojite vyuctovani by rozpocet rozhodilo."""
        redis = _FakeRedis()
        r = TpdReservation("client-1", 300)
        await self._with(redis, lambda: r.reserve("standard"))
        await self._with(redis, lambda: r.settle(100))
        await self._with(redis, lambda: r.settle(100))
        await self._with(redis, lambda: r.release())
        self.assertEqual(redis.value, 100)

    async def test_fail_closed_mode_rejects_when_redis_is_down(self):
        redis = _FakeRedis(fail=True)
        r = TpdReservation("client-1", 300)
        with self.assertRaises(RateLimitError):
            await self._with(redis, lambda: r.reserve("standard"), fail_mode="closed")

    async def test_fail_open_mode_allows_when_redis_is_down(self):
        redis = _FakeRedis(fail=True)
        r = TpdReservation("client-1", 300)
        await self._with(redis, lambda: r.reserve("standard"), fail_mode="open")
        self.assertEqual(r.reserved, 0)


class TestRequestCaps(unittest.TestCase):
    def test_message_count_is_capped(self):
        """Pole `messages` melo jen min_length=1."""
        caps = [
            getattr(c, "max_length", None)
            for c in ChatRequest.model_fields["messages"].metadata
        ]
        self.assertIn(MAX_MESSAGES_PER_REQUEST, caps, f"strop chybi, omezeni: {caps}")

    def test_too_many_messages_is_rejected(self):
        from pydantic import ValidationError as PydanticValidationError

        payload = {
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": "x"}] * (MAX_MESSAGES_PER_REQUEST + 1),
        }
        with self.assertRaises(PydanticValidationError):
            ChatRequest(**payload)

    def test_aggregate_prompt_cap_is_smaller_than_naive_product(self):
        """Samotny strop na pocet zprav nestaci: 200 x 100 000 znaku je porad
        prilis velke, proto existuje jeste agregatni limit."""
        self.assertLess(MAX_PROMPT_CHARS, MAX_MESSAGES_PER_REQUEST * 100_000)
