"""E2E tests against a running gateway instance.

Run with: pytest tests/test_e2e_live.py -v
Requires: gateway running on localhost:8000 with DB and Redis.
"""

import os

import httpx
import pytest

BASE = "http://localhost:8000"

# Synthetic placeholders — the real admin email is configured out-of-band in
# GATEWAY_ADMIN_EMAILS (see scripts/run-e2e.sh); never hard-code a real tenant UPN.
ADMIN_EMAIL = "admin@example.com"
VIEWER_EMAIL = "viewer@example.com"  # would need GATEWAY_VIEWER_EMAILS configured


def admin_headers():
    return {"X-Auth-Request-Email": ADMIN_EMAIL}


def mutation_headers():
    return {
        "X-Auth-Request-Email": ADMIN_EMAIL,
        "X-Requested-With": "XMLHttpRequest",
        "Content-Type": "application/json",
    }


@pytest.fixture(scope="module")
def live_client():
    """Check if gateway is running, skip if not."""
    try:
        r = httpx.get(f"{BASE}/health", timeout=3)
        if r.status_code not in (200, 500):
            pytest.skip("Gateway not running")
    except httpx.ConnectError:
        pytest.skip("Gateway not running on localhost:8000")
    return httpx.Client(base_url=BASE, timeout=10)


# ── Health ─────────────────────────────────────────────────

class TestHealth:
    def test_health_returns_200(self, live_client):
        r = live_client.get("/health")
        assert r.status_code == 200
        data = r.json()
        assert "status" in data
        assert "providers" in data


# ── CSRF ───────────────────────────────────────────────────

class TestCSRF:
    def test_post_without_csrf_header_rejected(self, live_client):
        r = live_client.post("/v1/admin/dlp/seed", headers=admin_headers())
        assert r.status_code == 403
        assert r.json()["error"]["code"] == "csrf_rejected"

    def test_delete_without_csrf_header_rejected(self, live_client):
        r = live_client.delete(
            "/v1/admin/rate-limits/client-overrides/00000000-0000-0000-0000-000000000000",
            headers=admin_headers(),
        )
        assert r.status_code == 403

    def test_get_no_csrf_required(self, live_client):
        r = live_client.get("/v1/admin/dlp/rules", headers=admin_headers())
        assert r.status_code != 403 or r.json().get("error", {}).get("code") != "csrf_rejected"


# ── DLP Rules ──────────────────────────────────────────────

class TestDlpRules:
    def test_list_rules(self, live_client):
        r = live_client.get("/v1/admin/dlp/rules", headers=admin_headers())
        assert r.status_code == 200
        data = r.json()
        assert "rules" in data
        assert "total" in data
        assert data["total"] >= 18  # seeded rules

    def test_get_seeded_rule(self, live_client):
        r = live_client.get("/v1/admin/dlp/rules", headers=admin_headers())
        rules = r.json()["rules"]
        assert len(rules) > 0
        rule = rules[0]
        assert "id" in rule
        assert "name" in rule
        assert "category" in rule
        assert "is_system" in rule

    def test_create_rule_valid(self, live_client):
        import uuid
        unique_name = f"e2e_test_{uuid.uuid4().hex[:8]}"
        r = live_client.post("/v1/admin/dlp/rules", headers=mutation_headers(), json={
            "name": unique_name,
            "category": "PII",
            "severity": "low",
            "pattern": r"\bTEST_SECRET_\w+\b",
            "description": "E2E test rule",
            "enabled": False,
        })
        assert r.status_code == 201
        data = r.json()
        assert data["rule"]["name"] == unique_name
        assert data["rule"]["is_system"] is False

    def test_create_rule_redos_rejected(self, live_client):
        r = live_client.post("/v1/admin/dlp/rules", headers=mutation_headers(), json={
            "name": "redos_test",
            "category": "SECRETS",
            "severity": "high",
            "pattern": "a+b+c+d+e+",  # 5 repetitions > max 3
        })
        assert r.status_code == 422
        data = r.json()
        assert data.get("error", data.get("detail", {}).get("error", {})).get("code") == "excessive_repetition"

    def test_create_rule_invalid_regex(self, live_client):
        r = live_client.post("/v1/admin/dlp/rules", headers=mutation_headers(), json={
            "name": "bad_regex",
            "category": "SECRETS",
            "severity": "high",
            "pattern": "[unclosed",
        })
        assert r.status_code == 422
        data = r.json()
        assert data.get("error", data.get("detail", {}).get("error", {})).get("code") == "invalid_regex"

    def test_create_rule_invalid_category(self, live_client):
        r = live_client.post("/v1/admin/dlp/rules", headers=mutation_headers(), json={
            "name": "bad_cat",
            "category": "INVALID",
            "severity": "high",
            "pattern": "test",
        })
        assert r.status_code == 422

    def test_seed_returns_count(self, live_client):
        """Seed endpoint should return a count (0 if already seeded, N if new)."""
        r = live_client.post("/v1/admin/dlp/seed", headers=mutation_headers())
        assert r.status_code == 200
        assert "seeded_count" in r.json()


# ── DLP Policy Matrix ─────────────────────────────────────

class TestDlpPolicyMatrix:
    def test_get_matrix(self, live_client):
        r = live_client.get("/v1/admin/dlp/policy-matrix", headers=admin_headers())
        assert r.status_code == 200
        data = r.json()
        assert "overrides" in data
        assert "source" in data

    def test_upsert_matrix_valid(self, live_client):
        r = live_client.put("/v1/admin/dlp/policy-matrix", headers=mutation_headers(), json={
            "provider_type": "local",
            "category": "PII",
            "action": "ALLOW",
        })
        assert r.status_code == 200

    def test_upsert_matrix_invalid_action(self, live_client):
        r = live_client.put("/v1/admin/dlp/policy-matrix", headers=mutation_headers(), json={
            "provider_type": "cloud",
            "category": "SECRETS",
            "action": "MAYBE",
        })
        assert r.status_code == 422


# ── DLP Regex Test ─────────────────────────────────────────

class TestDlpRegexTest:
    def test_valid_pattern_with_matches(self, live_client):
        r = live_client.post("/v1/admin/dlp/test", headers=mutation_headers(), json={
            "pattern": r"\d{4}",
            "sample_text": "Card: 1234-5678",
        })
        assert r.status_code == 200
        data = r.json()
        assert data["valid"] is True
        assert data["match_count"] == 2

    def test_invalid_pattern(self, live_client):
        r = live_client.post("/v1/admin/dlp/test", headers=mutation_headers(), json={
            "pattern": "[unclosed",
            "sample_text": "test",
        })
        assert r.status_code == 200
        data = r.json()
        assert data["valid"] is False
        assert "error" in data


# ── Rate Limits ────────────────────────────────────────────

class TestRateLimits:
    def test_list_tiers(self, live_client):
        r = live_client.get("/v1/admin/rate-limits/tiers", headers=admin_headers())
        assert r.status_code == 200
        tiers = r.json()["tiers"]
        assert len(tiers) == 3
        tier_names = {t["tier"] for t in tiers}
        assert tier_names == {"restricted", "standard", "premium"}
        for t in tiers:
            assert "rpm" in t
            assert "tpd" in t
            assert "source" in t

    def test_get_tier(self, live_client):
        r = live_client.get("/v1/admin/rate-limits/tiers/standard", headers=admin_headers())
        assert r.status_code == 200
        assert r.json()["tier"]["tier"] == "standard"

    def test_get_unknown_tier(self, live_client):
        r = live_client.get("/v1/admin/rate-limits/tiers/mega", headers=admin_headers())
        assert r.status_code == 404

    def test_list_client_overrides(self, live_client):
        r = live_client.get("/v1/admin/rate-limits/client-overrides", headers=admin_headers())
        assert r.status_code == 200
        assert "overrides" in r.json()


# ── Audit Log ──────────────────────────────────────────────

class TestAuditLog:
    def test_list_changes(self, live_client):
        r = live_client.get("/v1/admin/audit/config-changes", headers=admin_headers())
        assert r.status_code == 200
        data = r.json()
        assert "changes" in data
        assert "total" in data
        assert "next_cursor" in data

    def test_filter_by_entity_type(self, live_client):
        r = live_client.get("/v1/admin/audit/config-changes?entity_type=dlp_rule", headers=admin_headers())
        assert r.status_code == 200


# ── Config Status ──────────────────────────────────────────

class TestConfigStatus:
    def test_get_status(self, live_client):
        r = live_client.get("/v1/admin/config/status", headers=admin_headers())
        assert r.status_code == 200
        modules = r.json()["modules"]
        assert "dlp_rules" in modules
        assert "dlp_policy" in modules
        assert "rate_limit_tiers" in modules
        for m in modules.values():
            assert "source" in m
            assert "count" in m


# ── Approvals ──────────────────────────────────────────────

class TestApprovals:
    def test_list_approvals(self, live_client):
        r = live_client.get("/v1/admin/approvals", headers=admin_headers())
        assert r.status_code == 200
        assert "requests" in r.json()

    def test_pending_count(self, live_client):
        r = live_client.get("/v1/admin/approvals/pending-count", headers=admin_headers())
        assert r.status_code == 200
        assert "pending_count" in r.json()

    def test_approve_nonexistent(self, live_client):
        r = live_client.post(
            "/v1/admin/approvals/00000000-0000-0000-0000-000000000000/approve",
            headers=mutation_headers(),
            json={},
        )
        assert r.status_code == 404


# ── Dashboard (SQL sanity) ─────────────────────────────────

class TestDashboard:
    def test_summary_no_sql_error(self, live_client):
        """Dashboard summary should not crash with SQL syntax error."""
        r = live_client.get("/v1/admin/dashboard/summary", headers=admin_headers())
        assert r.status_code == 200

    def test_usage_by_time_no_sql_error(self, live_client):
        """Usage by time should not crash with SQL syntax error (nosec bug regression)."""
        r = live_client.get("/v1/admin/dashboard/usage-by-time", headers=admin_headers())
        assert r.status_code == 200

    def test_usage_by_model_no_sql_error(self, live_client):
        r = live_client.get("/v1/admin/dashboard/usage-by-model", headers=admin_headers())
        assert r.status_code == 200

    def test_requests_list(self, live_client):
        r = live_client.get("/v1/admin/dashboard/requests", headers=admin_headers())
        assert r.status_code == 200


# ── Metrics ────────────────────────────────────────────────

class TestMetrics:
    def test_prometheus_metrics_require_token(self, live_client):
        """Telemetrie je publikovana mimo identitni proxy, takze bez tokenu nesmi vydat telo.

        Puvodni verze tohoto testu asertovala 200 bez jakekoli hlavicky. To prestalo platit
        ve chvili, kdy se METRICS_TOKEN zacal predavat do kontejneru, a test to nezachytil,
        protoze je vyrazeny z CI.
        """
        r = live_client.get("/metrics")
        assert r.status_code == 401, "bez tokenu nesmi byt telemetrie dostupna"
        assert "http_requests_total" not in r.text

    def test_prometheus_metrics_available_with_token(self, live_client):
        token = os.environ.get("METRICS_TOKEN")
        if not token:
            pytest.skip("METRICS_TOKEN neni v prostredi; legitimni pripad nelze overit")
        r = live_client.get("/metrics", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 200
        assert "http_requests_total" in r.text
        assert "http_request_duration_seconds" in r.text
