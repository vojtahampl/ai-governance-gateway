"""Vlna 5 — provozni minimum.

* **5.1** Alerting mel nula prahovych pravidel a jeho vyhodnocovac mel fail-open:
  kdyz metriku nebylo mozne zmerit, podminka se `continue`-ovala, tedy povazovala
  za splnenou — pravidlo s neznamou metrikou vystrelilo POKAZDE. Alert, ktery nic
  nemeri, uci lidi alerty ignorovat.
* **5.4** Mezi "odvolat jednoho klienta" a "zastavit sluzbu" nebyl zadny krok.
* **5.5** `SAFE_FIELDS` v logovani bylo DEKLAROVANE A NIKDE NEPOUZITE: smycka
  mela blocklist internich atributu a vsechno ostatni pustila do logu.

Stdlib only.
"""

import json
import logging
import unittest
from unittest.mock import AsyncMock, patch

from app.exceptions import AuthorizationError, ContainmentError, GatewayError
from app.governance import containment
from app.observability.logging import StructuredJSONFormatter


def _record(**extra):
    rec = logging.LogRecord("t", logging.INFO, "p", 1, "zprava", None, None)
    for key, value in extra.items():
        setattr(rec, key, value)
    return rec


# ------------------------------------------------------- 5.5 log allowlist


class TestLogFieldAllowlist(unittest.TestCase):
    def setUp(self):
        self.fmt = StructuredJSONFormatter()

    def _format(self, **extra):
        return json.loads(self.fmt.format(_record(**extra)))

    def test_allowed_field_passes(self):
        self.assertEqual(self._format(request_id="req-1")["request_id"], "req-1")

    def test_unknown_field_is_dropped(self):
        out = self._format(api_key="tajne", prompt="obsah uzivatele")
        self.assertNotIn("api_key", out)
        self.assertNotIn("prompt", out)

    def test_dropped_fields_are_reported(self):
        """Tiche zahozeni by bylo stejne spatne jako tichy prusak."""
        out = self._format(api_key="x", prompt="y")
        self.assertEqual(out["dropped_fields"], ["api_key", "prompt"])

    def test_no_dropped_marker_when_nothing_dropped(self):
        self.assertNotIn("dropped_fields", self._format(request_id="r"))

    def test_long_value_is_truncated(self):
        out = self._format(value="x" * 5000)
        self.assertTrue(out["value"].endswith("chars]"))
        self.assertLess(len(out["value"]), 5000)

    def test_allowlist_covers_fields_the_code_actually_uses(self):
        """Allowlist musi krýt to, co kod loguje — jinak oprava zahodi provozni
        kontext a nikdo se nedozvi, proc chybi."""
        used = {
            "action", "categories", "category", "changes", "client_id", "count",
            "dlp_action", "dlp_categories", "request_id", "result", "risk_level",
            "risk_score", "rule_id", "rule_name", "tier", "user", "value", "version",
        }
        missing = used - StructuredJSONFormatter.SAFE_FIELDS
        self.assertEqual(missing, set(), f"allowlist nekryje pouzivana pole: {missing}")

    def test_base_fields_are_not_reported_as_dropped(self):
        out = self._format()
        self.assertNotIn("dropped_fields", out)
        self.assertEqual(out["service"], "ai-llm-gateway")


# ------------------------------------------------------- 5.4 containment


class TestContainmentState(unittest.TestCase):
    def test_normal_lets_everything_through(self):
        containment.check(containment.ContainmentState(), "client-1")

    def test_halted_refuses_everyone(self):
        state = containment.ContainmentState(containment.MODE_HALTED, reason="incident 42")
        with self.assertRaises(ContainmentError) as ctx:
            containment.check(state, "client-1")
        self.assertEqual(ctx.exception.reason, "incident 42")

    def test_restricted_allows_only_listed_clients(self):
        state = containment.ContainmentState(
            containment.MODE_RESTRICTED, frozenset({"client-ok"})
        )
        containment.check(state, "client-ok")
        with self.assertRaises(ContainmentError):
            containment.check(state, "client-other")

    def test_restricted_refuses_unknown_client(self):
        state = containment.ContainmentState(containment.MODE_RESTRICTED, frozenset({"a"}))
        with self.assertRaises(ContainmentError):
            containment.check(state, None)

    def test_containment_is_not_an_authorization_error(self):
        """Klient ma platne opravneni; omezeny je provoz. V auditu se to nesmi
        slevat s 'nedostatecna opravneni'."""
        self.assertTrue(issubclass(ContainmentError, GatewayError))
        self.assertFalse(issubclass(ContainmentError, AuthorizationError))

    def test_is_active_only_outside_normal(self):
        self.assertFalse(containment.ContainmentState().is_active)
        self.assertTrue(
            containment.ContainmentState(containment.MODE_HALTED).is_active
        )


class TestContainmentLoading(unittest.IsolatedAsyncioTestCase):
    class _Rows:
        def __init__(self, values):
            self._values = values

        def scalars(self):
            return self

        def all(self):
            class _R:
                def __init__(self, key, value):
                    self.key = key
                    self.value = value
            return [_R(k, v) for k, v in self._values.items()]

    class _DB:
        def __init__(self, values):
            self.values = values

        async def execute(self, *_a, **_kw):
            return TestContainmentLoading._Rows(self.values)

    async def test_unknown_mode_becomes_halted_not_normal(self):
        """Preklep v rezimu nesmi vest k tomu, ze se omezeni zrusi."""
        state = await containment._load(self._DB({containment.CONFIG_KEY_MODE: "haltd"}))
        self.assertEqual(state.mode, containment.MODE_HALTED)

    async def test_comma_separated_allow_list_is_parsed(self):
        state = await containment._load(self._DB({
            containment.CONFIG_KEY_MODE: "restricted",
            containment.CONFIG_KEY_ALLOWED: "a, b ,c",
        }))
        self.assertEqual(state.allowed_client_ids, frozenset({"a", "b", "c"}))

    async def test_missing_config_defaults_to_normal(self):
        state = await containment._load(self._DB({}))
        self.assertEqual(state.mode, containment.MODE_NORMAL)

    async def test_enforce_raises_when_halted(self):
        """Audit 2G1: the shared enforce() is the one choke point every path
        (API chat, SSO chat, MCP proxy) calls — halted must raise."""
        halted = containment.ContainmentState(containment.MODE_HALTED, reason="incident")
        with patch.object(containment, "current_state", AsyncMock(return_value=halted)):
            with self.assertRaises(ContainmentError):
                await containment.enforce(db=object(), client_id="client-1")

    async def test_enforce_passes_when_normal(self):
        normal = containment.ContainmentState()
        with patch.object(containment, "current_state", AsyncMock(return_value=normal)):
            await containment.enforce(db=object(), client_id="client-1")  # no raise

    async def test_read_failure_keeps_last_known_state(self):
        """Vypadek databaze nesmi tise zrusit aktivni containment."""
        halted = containment.ContainmentState(containment.MODE_HALTED, reason="incident")
        with patch.object(containment, "_last_known", halted):
            class _Store:
                async def get(self, *_a, **_kw):
                    raise RuntimeError("db down")

            with patch("app.admin_config.config_store.get_config_store", lambda: _Store()):
                state = await containment.current_state(object())
        self.assertEqual(state.mode, containment.MODE_HALTED)


# ------------------------------------------------------- 5.1 prahova pravidla


class TestThresholdEvaluation(unittest.IsolatedAsyncioTestCase):
    RULE = {
        "id": "rule-1",
        "name": "Test Rule",
        "severity": "high",
        "conditions": [{"field": "tpd_usage_ratio", "operator": "gte", "value": 0.8}],
    }

    async def test_unmeasurable_metric_does_not_fire(self):
        """Jadro opravy 5.1: driv se nemeritelna podminka `continue`-ovala, tedy
        povazovala za splnenou, a pravidlo vystrelilo pokazde."""
        import app.alerting.threshold_checker as tc

        async def _none(*_a, **_kw):
            return None

        with patch.object(tc, "_get_metric_value", _none):
            matched = await tc._conditions_match(self.RULE, "client-1")
        self.assertFalse(matched)

    async def test_unmeasurable_metric_is_logged(self):
        import app.alerting.threshold_checker as tc

        async def _none(*_a, **_kw):
            return None

        with patch.object(tc, "_get_metric_value", _none):
            with self.assertLogs("app.alerting.threshold_checker", level=logging.WARNING) as logs:
                await tc._conditions_match(self.RULE, "client-1")
        self.assertTrue(any("did NOT fire" in line for line in logs.output))

    async def test_rule_without_conditions_does_not_fire(self):
        import app.alerting.threshold_checker as tc

        self.assertFalse(await tc._conditions_match({"name": "x", "conditions": []}, "c"))

    async def test_matching_condition_fires(self):
        import app.alerting.threshold_checker as tc

        async def _value(*_a, **_kw):
            return 0.95

        with patch.object(tc, "_get_metric_value", _value):
            self.assertTrue(await tc._conditions_match(self.RULE, "client-1"))

    async def test_ratio_metric_divides_by_the_effective_limit(self):
        import app.alerting.threshold_checker as tc

        class _Redis:
            async def get(self, _key):
                return "800"

        async def _limits(_client, _tier):
            return (60, 1000)

        with patch("app.rate_limiter.service.get_redis", lambda: _Redis()), \
             patch("app.rate_limiter.service._get_effective_limits", _limits):
            value = await tc._get_metric_value("tpd_usage_ratio", {"client_id": "c1"})
        self.assertAlmostEqual(value, 0.8)

    async def test_wildcard_client_is_not_measurable_directly(self):
        import app.alerting.threshold_checker as tc

        self.assertIsNone(await tc._get_metric_value("tpd_usage", {"client_id": "*"}))

    async def test_unknown_metric_returns_none(self):
        import app.alerting.threshold_checker as tc

        self.assertIsNone(
            await tc._get_metric_value("zcela_vymyslena_metrika", {"client_id": "c1"})
        )

    async def test_fires_on_a_freshly_booted_host(self):
        """Cooldown pouzival `0` jako "nikdy nevystrelilo", ale `time.monotonic()`
        je na Linuxu cas od bootu — na cerstve nabootovanem stroji byl `now` mensi
        nez cooldown a prvnich 300 s neprosel zadny alert. Odhalilo to az CI."""
        import app.alerting.threshold_checker as tc

        fired = []

        async def _fire(_event, payload):
            fired.append(payload.get("client_id"))

        async def _targets(_rule):
            return ["c1"]

        async def _match(_rule, _client):
            return True

        tc._last_fired.clear()
        with patch.object(tc.time, "monotonic", lambda: 5.0), \
             patch.object(tc, "_resolve_targets", _targets), \
             patch.object(tc, "_conditions_match", _match), \
             patch("app.alerting.service.fire_alert", _fire):
            await tc._evaluate_threshold_rule(self.RULE)
        self.assertEqual(fired, ["c1"], "na cerstve nabootovanem hostiteli nevystrelil alert")

    async def test_cooldown_still_blocks_a_repeat(self):
        """Oprava studeneho startu nesmi cooldown vypnout."""
        import app.alerting.threshold_checker as tc

        fired = []

        async def _fire(_event, payload):
            fired.append(payload.get("client_id"))

        async def _targets(_rule):
            return ["c1"]

        async def _match(_rule, _client):
            return True

        tc._last_fired.clear()
        with patch.object(tc.time, "monotonic", lambda: 5.0), \
             patch.object(tc, "_resolve_targets", _targets), \
             patch.object(tc, "_conditions_match", _match), \
             patch("app.alerting.service.fire_alert", _fire):
            await tc._evaluate_threshold_rule(self.RULE)
            await tc._evaluate_threshold_rule(self.RULE)
        self.assertEqual(fired, ["c1"], "cooldown neblokoval opakovane vystreleni")

    async def test_cooldown_is_per_rule_and_client(self):
        """Jeden hlasity klient nesmi umlcet alerty pro ostatni."""
        import app.alerting.threshold_checker as tc

        fired = []

        async def _fire(event_type, payload):
            fired.append(payload.get("client_id"))

        async def _targets(_rule):
            return ["c1", "c2"]

        async def _match(_rule, _client):
            return True

        tc._last_fired.clear()
        # Cas se zmrazi zamerne nizko: test nesmi zavisel na uptime stroje.
        with patch.object(tc.time, "monotonic", lambda: 42.0), \
             patch.object(tc, "_resolve_targets", _targets), \
             patch.object(tc, "_conditions_match", _match), \
             patch("app.alerting.service.fire_alert", _fire):
            await tc._evaluate_threshold_rule(self.RULE)
            await tc._evaluate_threshold_rule(self.RULE)  # druhy pruchod v cooldownu
        self.assertEqual(sorted(fired), ["c1", "c2"])


class TestSeededRulesUseSupportedMetrics(unittest.IsolatedAsyncioTestCase):
    async def test_every_seeded_metric_is_implemented(self):
        """Pravidlo s nepodporovanou metrikou by vyrobilo presne ten stav, ktery
        vlna 5 opravuje: vypada nastavene a nemuze nikdy vystrelit."""
        import importlib.util
        from pathlib import Path

        import app.alerting.threshold_checker as tc

        spec = importlib.util.spec_from_file_location(
            "seed_alert_rules",
            Path(__file__).resolve().parent.parent / "scripts" / "seed_alert_rules.py",
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        class _Redis:
            async def get(self, _key):
                return "1"

        async def _limits(_client, _tier):
            return (60, 1000)

        with patch("app.rate_limiter.service.get_redis", lambda: _Redis()), \
             patch("app.rate_limiter.service._get_effective_limits", _limits):
            for rule in module.DEFAULT_RULES:
                for cond in rule["conditions"]:
                    with self.subTest(metric=cond["field"]):
                        value = await tc._get_metric_value(
                            cond["field"], {"client_id": "c1"}
                        )
                        self.assertIsNotNone(
                            value, f"metrika {cond['field']} neni implementovana"
                        )
