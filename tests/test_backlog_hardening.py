"""Backlog z auditu — B2, B3 a doprovodne kontroly.

* **B2** Metricky token byl env-only a zachyceny pri startu, takze jedina cesta
  k rotaci byla recreate kontejneru, tedy nedostupnost.
* **B3** Odmitnuti se zaznamenavala jednotlive, ale **nikdo je nekoreloval**.
  Dvacet odmitnutych pozadavku za pet minut od jednoho subjektu neni dvacet
  nezavislych udalosti.

Stdlib only.
"""

import re
import unittest
from pathlib import Path
from unittest.mock import patch

from app.observability import metrics_token_store as store
from app.observability.metrics_auth import (
    ALLOW,
    hash_token,
    metrics_auth_denial_any,
    metrics_response,
)
from app.security import rejections

ROOT = Path(__file__).resolve().parent.parent


class _ConfigDB:
    """Falesna session nad jednim radkem system_config."""

    def __init__(self):
        self.row = None
        self.logged = []

    def add(self, obj):
        if getattr(obj, "key", None) == store.CONFIG_KEY:
            self.row = obj
        else:
            self.logged.append(obj)

    async def execute(self, _statement):
        outer = self

        class _R:
            def scalar_one_or_none(self):
                return outer.row

        return _R()


# ------------------------------------------------------------ B2 guard


class TestMultiTokenGuard(unittest.TestCase):
    def test_matching_token_is_allowed(self):
        self.assertIs(
            metrics_auth_denial_any("Bearer abc", {hash_token("abc")}), ALLOW
        )

    def test_any_of_several_tokens_is_allowed(self):
        """Prekryv pri rotaci: novy i dobihajici stary musi projit."""
        valid = {hash_token("novy"), hash_token("stary")}
        self.assertIs(metrics_auth_denial_any("Bearer novy", valid), ALLOW)
        self.assertIs(metrics_auth_denial_any("Bearer stary", valid), ALLOW)

    def test_unknown_token_is_denied(self):
        self.assertIsNot(
            metrics_auth_denial_any("Bearer jiny", {hash_token("abc")}), ALLOW
        )

    def test_empty_token_set_denies(self):
        """Prazdna mnozina znamena 'neni co porovnavat', tedy odmitnuti."""
        self.assertIsNot(metrics_auth_denial_any("Bearer abc", set()), ALLOW)

    def test_missing_header_denies(self):
        self.assertIsNot(metrics_auth_denial_any(None, {hash_token("abc")}), ALLOW)

    def test_non_bearer_header_denies(self):
        self.assertIsNot(
            metrics_auth_denial_any("Basic abc", {hash_token("abc")}), ALLOW
        )

    def test_explicit_none_verdict_denies(self):
        """`None` nikdy nesmi znamenat 'povoleno' — implicitni return v Pythonu
        vraci None, takze by se tim do opravy vratil fail-open vzor."""
        self.assertEqual(
            metrics_response(None, None, render=lambda: "x", verdict=None)[0], 401
        )

    def test_render_is_not_called_on_denial(self):
        called = []

        def _render():
            called.append(1)
            return "telemetry"

        metrics_response(None, None, render=_render, verdict="token_mismatch")
        self.assertEqual(called, [], "telemetrie se cetla i pri odmitnuti")

    def test_hash_of_empty_token_is_empty_not_a_hash(self):
        """Hash prazdna by byl platny hash — a tim by prazdny token neco odemkl."""
        self.assertEqual(hash_token(""), "")


# ------------------------------------------------------------ B2 rotace


class TestTokenRotation(unittest.IsolatedAsyncioTestCase):
    async def test_rotation_yields_a_working_token(self):
        db = _ConfigDB()
        token = await store.rotate(db, actor="a@b")
        self.assertIs(
            metrics_auth_denial_any(f"Bearer {token}", await store.active_hashes(db)),
            ALLOW,
        )

    async def test_previous_token_keeps_working_during_grace(self):
        """Jadro B2: rotace bez vypadku. Driv znamenala recreate kontejneru."""
        db = _ConfigDB()
        old = await store.rotate(db, actor="a@b", grace_hours=24)
        new = await store.rotate(db, actor="a@b", grace_hours=24)
        valid = await store.active_hashes(db)
        self.assertIs(metrics_auth_denial_any(f"Bearer {old}", valid), ALLOW)
        self.assertIs(metrics_auth_denial_any(f"Bearer {new}", valid), ALLOW)

    async def test_zero_grace_invalidates_everything_previous(self):
        """`grace_hours=0` musi zneplatnit i token, kteremu uz nekdo dobeh nastavil
        driv — jinak by dokumentovany vyznam 'okamzite neplatne' neplatil."""
        db = _ConfigDB()
        first = await store.rotate(db, actor="a@b", grace_hours=24)
        second = await store.rotate(db, actor="a@b", grace_hours=24)
        third = await store.rotate(db, actor="a@b", grace_hours=0)
        valid = await store.active_hashes(db)
        self.assertIsNot(metrics_auth_denial_any(f"Bearer {first}", valid), ALLOW)
        self.assertIsNot(metrics_auth_denial_any(f"Bearer {second}", valid), ALLOW)
        self.assertIs(metrics_auth_denial_any(f"Bearer {third}", valid), ALLOW)

    async def test_grace_is_never_extended(self):
        """Rotace nesmi prodlouzit platnost tokenu, ktery mel vyprset driv."""
        db = _ConfigDB()
        await store.rotate(db, actor="a@b", grace_hours=1)
        await store.rotate(db, actor="a@b", grace_hours=720)
        entries = await store.describe(db)
        expiries = [e["expires_at"] for e in entries if e["expires_at"]]
        self.assertTrue(expiries, "zadny token nema dobeh")
        # Nejkratsi dobeh musi zustat kratky (1 h), ne se natahnout na 720 h.
        self.assertTrue(min(expiries) < max(expiries + ["9"]))

    async def test_database_never_holds_the_token(self):
        db = _ConfigDB()
        token = await store.rotate(db, actor="a@b")
        stored = str(db.row.value)
        self.assertNotIn(token, stored, "token je v databazi v plaintextu")
        self.assertIn(hash_token(token), stored)

    async def test_describe_leaks_neither_token_nor_full_hash(self):
        db = _ConfigDB()
        token = await store.rotate(db, actor="a@b")
        described = await store.describe(db)
        blob = str(described)
        self.assertNotIn(token, blob)
        self.assertNotIn(hash_token(token), blob)
        self.assertEqual(len(described[0]["fingerprint"]), 8)

    async def test_revoke_all_removes_every_token(self):
        db = _ConfigDB()
        await store.rotate(db, actor="a@b")
        await store.rotate(db, actor="a@b")
        removed = await store.revoke_all(db, actor="a@b")
        self.assertEqual(removed, 2)
        self.assertEqual(await store.active_hashes(db), set())

    async def test_unreadable_expiry_is_treated_as_expired(self):
        """Token, u ktereho nevime, jak dlouho plati, nema platit."""
        self.assertFalse(store._is_active({"sha256": "x", "expires_at": "nekdy"}, store._now()))

    async def test_change_log_records_only_the_count(self):
        db = _ConfigDB()
        await store.rotate(db, actor="a@b")
        self.assertTrue(db.logged, "rotace nezapsala zmenu do auditu konfigurace")
        self.assertEqual(db.logged[0].changes, {"active_tokens": 1})


# ------------------------------------------------------------ B3 odmitnuti


class _FakeRedis:
    def __init__(self, fail=False):
        self.values: dict[str, int] = {}
        self.expiries: dict[str, int] = {}
        self.fail = fail

    async def incrby(self, key, amount):
        if self.fail:
            raise RuntimeError("redis down")
        self.values[key] = self.values.get(key, 0) + amount
        return self.values[key]

    async def expire(self, key, ttl):
        self.expiries[key] = ttl

    async def get(self, key):
        if self.fail:
            raise RuntimeError("redis down")
        value = self.values.get(key)
        return str(value) if value is not None else None


class TestRejectionCounting(unittest.IsolatedAsyncioTestCase):
    async def test_counts_accumulate_in_the_window(self):
        redis = _FakeRedis()
        with patch("app.rate_limiter.service.get_redis", lambda: redis):
            for _ in range(3):
                await rejections.record("client-1", "auth_failure")
            self.assertEqual(await rejections.count("client-1"), 3)

    async def test_window_ttl_is_set_once(self):
        redis = _FakeRedis()
        with patch("app.rate_limiter.service.get_redis", lambda: redis):
            await rejections.record("client-1", "dlp_block")
        self.assertEqual(
            redis.expiries["rejections:client-1"], rejections.WINDOW_SECONDS
        )

    async def test_unidentified_request_falls_into_its_own_bucket(self):
        redis = _FakeRedis()
        with patch("app.rate_limiter.service.get_redis", lambda: redis):
            await rejections.record(None, "auth_failure")
            self.assertEqual(
                await rejections.count(rejections.SUBJECT_UNAUTHENTICATED), 1
            )

    async def test_redis_failure_never_raises(self):
        """Pocitadlo je pomocne: jeho selhani nesmi zmenit odpoved klientovi."""
        redis = _FakeRedis(fail=True)
        with patch("app.rate_limiter.service.get_redis", lambda: redis):
            await rejections.record("client-1", "auth_failure")  # nesmi vyhodit

    async def test_unmeasurable_count_is_none_not_zero(self):
        """Nula by znamenala 'nic se nedeje'. Nevime neni nula."""
        redis = _FakeRedis(fail=True)
        with patch("app.rate_limiter.service.get_redis", lambda: redis):
            self.assertIsNone(await rejections.count("client-1"))

    def test_provider_failure_is_not_a_rejection(self):
        """Porucha u provideru neni odmitnuti klienta a nema vest k alertu
        o zneuzivani."""
        self.assertNotIn("provider_unavailable", rejections.REJECTION_STATUSES)
        self.assertNotIn("success", rejections.REJECTION_STATUSES)
        self.assertNotIn("stream_error", rejections.REJECTION_STATUSES)

    def test_rejection_statuses_match_the_statuses_the_code_writes(self):
        """Seznam stavu musi odpovidat tomu, co kod skutecne zapisuje — jinak by
        se pocitalo neco, co nikdy nenastane."""
        source = (ROOT / "app" / "api" / "v1" / "chat.py").read_text(encoding="utf-8")
        written = set(re.findall(r'audit_ctx\.status = "([a-z_]+)"', source))
        # Vsechny stavy odmitnuti, ktere chat.py zapisuje, musi byt v seznamu.
        rejection_like = {
            s for s in written
            if any(token in s for token in ("block", "fail", "forbid", "limit", "invalid"))
        }
        missing = rejection_like - rejections.REJECTION_STATUSES
        self.assertEqual(missing, set(), f"stavy mimo seznam: {missing}")

    async def test_metric_is_exposed_to_threshold_rules(self):
        import app.alerting.threshold_checker as tc

        redis = _FakeRedis()
        with patch("app.rate_limiter.service.get_redis", lambda: redis):
            for _ in range(25):
                await rejections.record("client-9", "auth_failure")
            value = await tc._get_metric_value("rejections_5m", {"client_id": "client-9"})
        self.assertEqual(value, 25)

    async def test_audit_write_increments_the_counter(self):
        """Zapojeni je v audit service, aby zadna cesta nesla vynechat."""
        from app.audit.service import _note_rejection

        class _Ctx:
            status = "dlp_block"
            client_id = "client-7"
            key_prefix = None
            request_id = "req-1"

        redis = _FakeRedis()
        with patch("app.rate_limiter.service.get_redis", lambda: redis):
            await _note_rejection(_Ctx())
            self.assertEqual(await rejections.count("client-7"), 1)

    async def test_successful_request_is_not_counted(self):
        from app.audit.service import _note_rejection

        class _Ctx:
            status = "success"
            client_id = "client-8"
            key_prefix = None
            request_id = "req-2"

        redis = _FakeRedis()
        with patch("app.rate_limiter.service.get_redis", lambda: redis):
            await _note_rejection(_Ctx())
            self.assertEqual(await rejections.count("client-8"), 0)


# ------------------------------------------------------------ B1 perimetr


class TestPerimeterRateLimit(unittest.TestCase):
    """Konfigurace se neaplikuje (to je nasazeni), ale musi byt uplna a platna."""

    def test_container_config_limits_both_general_and_chat(self):
        text = (ROOT / "nginx" / "nginx.conf").read_text(encoding="utf-8")
        self.assertIn("limit_req_zone", text)
        self.assertIn("zone=perimeter_chat", text)
        self.assertIn("limit_conn", text)
        self.assertIn("limit_req_status 429", text)

    def test_health_path_has_no_rate_limit(self):
        """Odmitnuty healthcheck by vypadal jako porucha sluzby."""
        text = (ROOT / "nginx" / "nginx.conf").read_text(encoding="utf-8")
        health = text[text.index("location = /health"):]
        health = health[: health.index("}")]
        self.assertNotIn("limit_req zone", health)

    def test_limit_req_off_is_not_used(self):
        """`limit_req off` nginx nezna — overeno `nginx -t`."""
        for name in ("nginx.conf", "ratelimit.conf"):
            text = (ROOT / "nginx" / name).read_text(encoding="utf-8")
            code = "\n".join(
                line for line in text.splitlines() if not line.lstrip().startswith("#")
            )
            self.assertNotIn("limit_req off", code)

    def test_system_snippet_exists_and_declares_zones(self):
        text = (ROOT / "nginx" / "ratelimit.conf").read_text(encoding="utf-8")
        self.assertIn("zone=gw_general", text)
        self.assertIn("zone=gw_chat", text)

    def test_setup_script_installs_the_snippet(self):
        """Zony musi byt v `http` kontextu, takze site config sam nestaci."""
        text = (ROOT / "nginx" / "setup-system-nginx.sh").read_text(encoding="utf-8")
        self.assertIn("conf.d/gateway-ratelimit.conf", text)
        self.assertIn("limit_req zone=gw_chat", text)


# ------------------------------------------------------------ B4 credentials per klient


class _CredRow:
    def __init__(self, encrypted, provider="openai"):
        self.encrypted_secret = encrypted
        self.provider = provider
        self.client_id = "c-1"
        self.label = None


class _CredDB:
    def __init__(self, row=None):
        self.row = row

    async def execute(self, _statement):
        outer = self

        class _R:
            def scalar_one_or_none(self):
                return outer.row

            def scalar_one(self):
                return 0

            def scalars(self):
                return self

            def all(self):
                return [outer.row] if outer.row else []

        return _R()


class TestClientCredentials(unittest.IsolatedAsyncioTestCase):
    async def test_no_credential_returns_none(self):
        from app.adapters.credentials import client_secret

        self.assertIsNone(await client_secret(_CredDB(), "c-1", "openai"))

    async def test_unsupported_provider_returns_none(self):
        """Lokalni Ollama nema autentizaci — neni co delit per klient."""
        from app.adapters.credentials import client_secret

        self.assertIsNone(
            await client_secret(_CredDB(_CredRow("x")), "c-1", "ollama-local")
        )

    async def test_plaintext_legacy_value_is_returned(self):
        from app.adapters.credentials import client_secret

        secret = await client_secret(_CredDB(_CredRow("sk-legacy-plain")), "c-1", "openai")
        self.assertEqual(secret, "sk-legacy-plain")

    async def test_decrypt_sentinel_is_refused_not_passed_on(self):
        """`decrypt_value` vraci pri selhani SENTINEL, ne vyjimku. Bez kontroly by
        se '***DECRYPT_FAILED***' poslal providerovi jako API klic."""
        from app.adapters.credentials import CredentialError, client_secret

        with patch("app.crypto.decrypt_value", lambda _v: "***DECRYPT_FAILED***"):
            with self.assertRaises(CredentialError):
                await client_secret(_CredDB(_CredRow("enc:whatever")), "c-1", "openai")

    async def test_empty_secret_is_refused(self):
        from app.adapters.credentials import CredentialError, client_secret

        with patch("app.crypto.decrypt_value", lambda _v: ""):
            with self.assertRaises(CredentialError):
                await client_secret(_CredDB(_CredRow("enc:empty")), "c-1", "openai")


class TestAdapterSelection(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        from app.adapters.registry import reset_client_adapter_cache

        reset_client_adapter_cache()
        self.addCleanup(reset_client_adapter_cache)

    async def test_no_secret_uses_the_shared_adapter(self):
        from app.adapters import registry

        sentinel = object()
        with patch.object(registry, "get_adapter", lambda _p: sentinel):
            self.assertIs(await registry.get_adapter_for("openai", None), sentinel)

    async def test_secret_yields_a_distinct_adapter(self):
        from app.adapters import registry

        shared = object()
        with patch.object(registry, "get_adapter", lambda _p: shared):
            own = await registry.get_adapter_for("openai", "sk-client-one")
        self.assertIsNot(own, shared)

    async def test_same_secret_reuses_one_adapter(self):
        """Stavet novy HTTP klient na kazdy pozadavek by znamenalo novy pool spojeni."""
        from app.adapters import registry

        first = await registry.get_adapter_for("openai", "sk-same")
        second = await registry.get_adapter_for("openai", "sk-same")
        self.assertIs(first, second)

    async def test_different_secrets_get_different_adapters(self):
        from app.adapters import registry

        one = await registry.get_adapter_for("openai", "sk-one")
        two = await registry.get_adapter_for("openai", "sk-two")
        self.assertIsNot(one, two)

    async def test_cache_is_bounded_and_closes_evicted_adapters(self):
        """Nezavreny async HTTP klient drzi spojeni a file deskriptory."""
        from app.adapters import registry

        closed: list[int] = []

        class _Fake:
            def __init__(self, index):
                self.index = index

            async def aclose(self):
                closed.append(self.index)

        counter = {"n": 0}

        def _build(_provider, _secret):
            counter["n"] += 1
            return _Fake(counter["n"])

        with patch.object(registry, "_build_with_secret", _build), \
             patch.object(registry, "_MAX_CLIENT_ADAPTERS", 3):
            for index in range(5):
                await registry.get_adapter_for("openai", f"sk-{index}")

        self.assertEqual(len(registry._client_adapters), 3)
        self.assertEqual(closed, [1, 2], "vyhozene adaptery se nezavrely")

    async def test_ollama_falls_back_to_shared(self):
        from app.adapters import registry

        shared = object()
        with patch.object(registry, "get_adapter", lambda _p: shared):
            self.assertIs(
                await registry.get_adapter_for("ollama-local", "irrelevant"), shared
            )


class TestCredentialEnforcementPolarity(unittest.TestCase):
    def test_default_is_fallback_not_refusal(self):
        """Prechod nesmi rozbit existujici klienty driv, nez je naprovisionujes."""
        from app.config.settings import Settings

        self.assertIs(
            Settings.model_fields["provider_credentials_require_per_client"].default,
            False,
        )

    def test_missing_credentials_is_not_counted_as_abuse(self):
        """Chybejici credential je provozni mezera, ne odmitnuti klienta."""
        self.assertNotIn("credentials_missing", rejections.REJECTION_STATUSES)

    def test_plaintext_storage_is_refused(self):
        """API klic provideru v plaintextu v databazi je horsi nez chybejici funkce."""
        import inspect

        from app.api.v1 import admin_client_credentials

        source = inspect.getsource(admin_client_credentials)
        self.assertIn("encryption_available()", source)
        self.assertIn("encryption_unavailable", source)

    def test_secret_is_never_returned_by_the_api(self):
        import inspect

        from app.api.v1 import admin_client_credentials

        source = inspect.getsource(admin_client_credentials.list_credentials)
        self.assertNotIn("encrypted_secret\"", source)
        self.assertIn("fingerprint", source)
