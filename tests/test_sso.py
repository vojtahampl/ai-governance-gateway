"""
Unit tests for SSO authentication module.
Tests cover: user extraction, role resolution, admin detection, trusted proxy validation.
"""
import base64
import json
from unittest.mock import MagicMock, patch

import jwt
import pytest

import app.auth.sso as sso_module
from app.auth.sso import SSOUser, _resolve_roles, get_current_user

# --- SSOUser model ---

def test_sso_user_is_admin():
    user = SSOUser(email="admin@company.com", roles=["gateway_user", "gateway_admin"])
    assert user.is_admin is True


def test_sso_user_is_not_admin():
    user = SSOUser(email="user@company.com", roles=["gateway_user"])
    assert user.is_admin is False


def test_sso_user_no_roles():
    user = SSOUser(email="user@company.com", roles=[])
    assert user.is_admin is False


# --- Role resolution ---

def test_resolve_roles_regular_user():
    """Non-admin user gets gateway_user only."""
    with patch("app.auth.sso._ADMIN_EMAILS", set()):
        roles = _resolve_roles("user@company.com")
        assert roles == ["gateway_user"]


def test_resolve_roles_admin_user():
    with patch("app.auth.sso._ADMIN_EMAILS", {"admin@company.com"}):
        roles = _resolve_roles("admin@company.com")
        assert "gateway_admin" in roles
        assert "gateway_user" in roles


def test_resolve_roles_case_insensitive():
    with patch("app.auth.sso._ADMIN_EMAILS", {"admin@company.com"}):
        roles = _resolve_roles("Admin@Company.com")
        assert "gateway_admin" in roles


# --- Helpers ---

def _make_jwt(claims: dict) -> str:
    """Create a minimal unsigned JWT for testing (header.payload.signature)."""
    header = base64.urlsafe_b64encode(json.dumps({"alg": "none"}).encode()).rstrip(b"=").decode()
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    return f"{header}.{payload}."


def _make_request(email=None, auth_header="", client_ip="172.18.0.3"):
    """Create a mock Request with SSO headers and client IP."""
    request = MagicMock()
    headers = {
        "X-Auth-Request-Email": email,
        "Authorization": auth_header,
    }
    request.headers = MagicMock()
    request.headers.get = MagicMock(side_effect=lambda key, *args: headers.get(key, args[0] if args else None))
    request.client = MagicMock()
    request.client.host = client_ip
    return request


def _mock_settings(trusted_proxy_ips=None):
    """Create a mock Settings with trusted_proxy_ips."""
    settings = MagicMock()
    settings.trusted_proxy_ips = trusted_proxy_ips
    settings.sso_jwks_url = None
    settings.sso_audience = None
    # Real string, not a MagicMock: claim_values() walks this as a dot-path.
    settings.sso_roles_claim = "roles"
    # Reset JWKS client singleton to avoid test pollution
    sso_module._jwks_client = None
    return settings


# --- get_current_user ---

@pytest.mark.asyncio
async def test_get_current_user_missing_email_raises_401():
    from fastapi import HTTPException
    # No email header, but trusted proxy configured so IP check passes
    request = _make_request(email=None, client_ip="172.18.0.3")

    with patch("app.auth.sso.get_settings", return_value=_mock_settings(trusted_proxy_ips="172.18.0.3")):
        with pytest.raises(HTTPException) as exc_info:
            await get_current_user(request)
    assert exc_info.value.status_code == 401


@pytest.mark.asyncio
async def test_get_current_user_with_email_only():
    """When no JWT is provided, roles come from _resolve_roles fallback."""
    request = _make_request(email="user@company.com", client_ip="172.18.0.3")

    with patch("app.auth.sso.get_settings", return_value=_mock_settings(trusted_proxy_ips="172.18.0.3")):
        with patch("app.auth.sso._ADMIN_EMAILS", set()):
            user = await get_current_user(request)
    assert user.email == "user@company.com"
    assert "gateway_user" in user.roles
    assert user.is_admin is False


@pytest.mark.asyncio
async def test_get_current_user_with_jwt_roles():
    """Roles are extracted from id_token when JWKS is configured and JWT verifies."""
    from unittest.mock import MagicMock
    token = _make_jwt({"roles": ["gateway_user", "gateway_admin"], "name": "Test Admin"})
    request = _make_request(email="admin@company.com", auth_header=f"Bearer {token}")

    mock_signing_key = MagicMock()
    mock_signing_key.key = "fake-key"
    mock_jwks = MagicMock()
    mock_jwks.get_signing_key_from_jwt.return_value = mock_signing_key

    mock_settings = _mock_settings(trusted_proxy_ips="172.18.0.3")
    mock_settings.sso_jwks_url = "https://login.microsoftonline.com/tenant/discovery/v2.0/keys"
    mock_settings.sso_audience = "api://gateway"

    decoded_claims = {"roles": ["gateway_user", "gateway_admin"], "name": "Test Admin"}

    with patch("app.auth.sso.get_settings", return_value=mock_settings):
        with patch("app.auth.sso._get_jwks_client", return_value=mock_jwks):
            with patch("app.auth.sso.jwt.decode", return_value=decoded_claims):
                user = await get_current_user(request)
    assert user.is_admin is True
    assert user.name == "Test Admin"
    assert "gateway_admin" in user.roles


@pytest.mark.asyncio
async def test_get_current_user_malformed_jwt_fallback():
    """Malformed JWT with JWKS configured falls back to email-based role resolution."""
    from unittest.mock import MagicMock
    request = _make_request(email="user@company.com", auth_header="Bearer not-a-valid-jwt", client_ip="172.18.0.3")

    mock_jwks = MagicMock()
    mock_jwks.get_signing_key_from_jwt.side_effect = jwt.DecodeError("bad token")

    mock_settings = _mock_settings(trusted_proxy_ips="172.18.0.3")
    mock_settings.sso_jwks_url = "https://login.microsoftonline.com/tenant/discovery/v2.0/keys"
    mock_settings.sso_audience = "api://gateway"

    with patch("app.auth.sso.get_settings", return_value=mock_settings):
        with patch("app.auth.sso._get_jwks_client", return_value=mock_jwks):
            with patch("app.auth.sso._ADMIN_EMAILS", set()):
                user = await get_current_user(request)
    assert user.email == "user@company.com"
    assert "gateway_user" in user.roles


@pytest.mark.asyncio
async def test_get_current_user_jwt_without_roles_falls_back():
    """JWT with no roles claim triggers fallback to admin email list."""
    from unittest.mock import MagicMock
    token = _make_jwt({"name": "No Roles User"})
    request = _make_request(email="admin@company.com", auth_header=f"Bearer {token}")

    mock_signing_key = MagicMock()
    mock_signing_key.key = "fake-key"
    mock_jwks = MagicMock()
    mock_jwks.get_signing_key_from_jwt.return_value = mock_signing_key

    mock_settings = _mock_settings(trusted_proxy_ips="172.18.0.3")
    mock_settings.sso_jwks_url = "https://login.microsoftonline.com/tenant/discovery/v2.0/keys"
    mock_settings.sso_audience = "api://gateway"

    decoded_claims = {"name": "No Roles User"}  # no 'roles' key

    with patch("app.auth.sso.get_settings", return_value=mock_settings):
        with patch("app.auth.sso._get_jwks_client", return_value=mock_jwks):
            with patch("app.auth.sso.jwt.decode", return_value=decoded_claims):
                with patch("app.auth.sso._ADMIN_EMAILS", {"admin@company.com"}):
                    user = await get_current_user(request)
    assert user.is_admin is True
    assert user.name == "No Roles User"


# --- GL3: token roles must be bound to the proxy-asserted identity ---

@pytest.mark.asyncio
async def test_get_current_user_jwt_identity_match_grants_roles():
    """A verified token whose subject matches X-Auth-Request-Email keeps its roles."""
    token = _make_jwt({"roles": ["gateway_user", "gateway_admin"], "name": "Test Admin"})
    request = _make_request(email="admin@company.com", auth_header=f"Bearer {token}")

    mock_signing_key = MagicMock()
    mock_signing_key.key = "fake-key"
    mock_jwks = MagicMock()
    mock_jwks.get_signing_key_from_jwt.return_value = mock_signing_key

    mock_settings = _mock_settings(trusted_proxy_ips="172.18.0.3")
    mock_settings.sso_jwks_url = "https://login.microsoftonline.com/tenant/discovery/v2.0/keys"
    mock_settings.sso_audience = "api://gateway"

    decoded_claims = {
        "roles": ["gateway_user", "gateway_admin"],
        "name": "Test Admin",
        "preferred_username": "admin@company.com",
    }

    with patch("app.auth.sso.get_settings", return_value=mock_settings):
        with patch("app.auth.sso._get_jwks_client", return_value=mock_jwks):
            with patch("app.auth.sso.jwt.decode", return_value=decoded_claims):
                user = await get_current_user(request)
    assert user.is_admin is True
    assert "gateway_admin" in user.roles


@pytest.mark.asyncio
async def test_get_current_user_jwt_identity_match_case_insensitive():
    """Identity binding ignores case, like the rest of the email handling."""
    token = _make_jwt({"roles": ["gateway_admin"]})
    request = _make_request(email="Admin@Company.com", auth_header=f"Bearer {token}")

    mock_signing_key = MagicMock()
    mock_signing_key.key = "fake-key"
    mock_jwks = MagicMock()
    mock_jwks.get_signing_key_from_jwt.return_value = mock_signing_key

    mock_settings = _mock_settings(trusted_proxy_ips="172.18.0.3")
    mock_settings.sso_jwks_url = "https://login.microsoftonline.com/tenant/discovery/v2.0/keys"
    mock_settings.sso_audience = "api://gateway"

    decoded_claims = {"roles": ["gateway_admin"], "preferred_username": "admin@company.com"}

    with patch("app.auth.sso.get_settings", return_value=mock_settings):
        with patch("app.auth.sso._get_jwks_client", return_value=mock_jwks):
            with patch("app.auth.sso.jwt.decode", return_value=decoded_claims):
                user = await get_current_user(request)
    assert user.is_admin is True


@pytest.mark.asyncio
async def test_get_current_user_jwt_identity_mismatch_rejected():
    """GL3: a valid token whose subject differs from the header email is rejected (403).

    Without this the roles/name of one principal's token would attach to another
    principal's header identity — privilege confusion and audit-log forgery.
    """
    from fastapi import HTTPException

    token = _make_jwt({"roles": ["gateway_admin"], "name": "Someone Else"})
    request = _make_request(email="admin@company.com", auth_header=f"Bearer {token}")

    mock_signing_key = MagicMock()
    mock_signing_key.key = "fake-key"
    mock_jwks = MagicMock()
    mock_jwks.get_signing_key_from_jwt.return_value = mock_signing_key

    mock_settings = _mock_settings(trusted_proxy_ips="172.18.0.3")
    mock_settings.sso_jwks_url = "https://login.microsoftonline.com/tenant/discovery/v2.0/keys"
    mock_settings.sso_audience = "api://gateway"

    decoded_claims = {
        "roles": ["gateway_admin"],
        "name": "Someone Else",
        "preferred_username": "attacker@evil.com",
    }

    with patch("app.auth.sso.get_settings", return_value=mock_settings), \
         patch("app.auth.sso._get_jwks_client", return_value=mock_jwks), \
         patch("app.auth.sso.jwt.decode", return_value=decoded_claims), \
         patch("app.auth.sso._ADMIN_EMAILS", {"admin@company.com"}), \
         patch("app.alerting.service.fire_alert", new_callable=lambda: _AsyncNoop()):
        with pytest.raises(HTTPException) as exc:
            await get_current_user(request)

    assert exc.value.status_code == 403
    assert exc.value.detail["error"]["code"] == "identity_mismatch"


@pytest.mark.asyncio
async def test_get_current_user_jwt_mismatch_in_email_claim_rejected():
    """Mismatch is detected in the `email` claim too, not only preferred_username."""
    from fastapi import HTTPException

    token = _make_jwt({"roles": ["gateway_admin"]})
    request = _make_request(email="admin@company.com", auth_header=f"Bearer {token}")

    mock_signing_key = MagicMock()
    mock_signing_key.key = "fake-key"
    mock_jwks = MagicMock()
    mock_jwks.get_signing_key_from_jwt.return_value = mock_signing_key

    mock_settings = _mock_settings(trusted_proxy_ips="172.18.0.3")
    mock_settings.sso_jwks_url = "https://login.microsoftonline.com/tenant/discovery/v2.0/keys"
    mock_settings.sso_audience = "api://gateway"

    decoded_claims = {"roles": ["gateway_admin"], "email": "victim@company.com"}

    with patch("app.auth.sso.get_settings", return_value=mock_settings), \
         patch("app.auth.sso._get_jwks_client", return_value=mock_jwks), \
         patch("app.auth.sso.jwt.decode", return_value=decoded_claims), \
         patch("app.alerting.service.fire_alert", new_callable=lambda: _AsyncNoop()):
        with pytest.raises(HTTPException) as exc:
            await get_current_user(request)

    assert exc.value.status_code == 403
    assert exc.value.detail["error"]["code"] == "identity_mismatch"


# --- Trusted proxy IP validation (CWE-345 mitigation) ---

@pytest.mark.asyncio
async def test_trusted_proxy_not_configured_rejects_sso_header():
    """FIND-002: When TRUSTED_PROXY_IPS is not set but X-Auth-Request-Email is present, reject 403."""
    from fastapi import HTTPException
    request = _make_request(email="user@company.com", client_ip="10.0.0.99")

    with patch("app.auth.sso.get_settings", return_value=_mock_settings(trusted_proxy_ips=None)):
        with pytest.raises(HTTPException) as exc_info:
            await get_current_user(request)
    assert exc_info.value.status_code == 403
    assert "proxy_not_trusted" in str(exc_info.value.detail)


@pytest.mark.asyncio
async def test_trusted_proxy_allows_configured_ip():
    """Request from a configured trusted IP passes validation."""
    request = _make_request(email="user@company.com", client_ip="172.18.0.3")

    with patch("app.auth.sso.get_settings", return_value=_mock_settings(trusted_proxy_ips="172.18.0.3")):
        with patch("app.auth.sso._ADMIN_EMAILS", set()):
            user = await get_current_user(request)
    assert user.email == "user@company.com"


@pytest.mark.asyncio
async def test_trusted_proxy_allows_multiple_ips():
    """Multiple trusted IPs are supported (comma-separated)."""
    request = _make_request(email="user@company.com", client_ip="172.18.0.5")

    with patch("app.auth.sso.get_settings", return_value=_mock_settings(trusted_proxy_ips="172.18.0.3, 172.18.0.5")):
        with patch("app.auth.sso._ADMIN_EMAILS", set()):
            user = await get_current_user(request)
    assert user.email == "user@company.com"


@pytest.mark.asyncio
async def test_trusted_proxy_rejects_untrusted_ip():
    """Request from an untrusted IP is rejected with 403."""
    from fastapi import HTTPException
    request = _make_request(email="admin@company.com", client_ip="10.0.0.99")

    with patch("app.auth.sso.get_settings", return_value=_mock_settings(trusted_proxy_ips="172.18.0.3")):
        with pytest.raises(HTTPException) as exc_info:
            await get_current_user(request)
    assert exc_info.value.status_code == 403
    assert "untrusted_proxy" in str(exc_info.value.detail)


@pytest.mark.asyncio
async def test_trusted_proxy_rejects_forged_admin_from_docker():
    """Simulates another container forging admin identity — must be blocked."""
    from fastapi import HTTPException
    request = _make_request(email="admin@company.com", client_ip="172.18.0.10")

    with patch("app.auth.sso.get_settings", return_value=_mock_settings(trusted_proxy_ips="172.18.0.3")):
        with pytest.raises(HTTPException) as exc_info:
            await get_current_user(request)
    assert exc_info.value.status_code == 403


# --- Security: JWT without JWKS must be rejected (not decoded unverified) ---

@pytest.mark.asyncio
async def test_jwt_rejected_when_jwks_not_configured():
    """Critical: presenting a Bearer token when JWKS URL is not configured must return 503, not decode unverified."""
    from fastapi import HTTPException
    token = _make_jwt({"roles": ["gateway_admin"], "name": "Attacker"})
    request = _make_request(email="attacker@evil.com", auth_header=f"Bearer {token}", client_ip="172.18.0.3")

    mock_settings = _mock_settings(trusted_proxy_ips="172.18.0.3")
    # sso_jwks_url and sso_audience are both None (default in _mock_settings)

    with patch("app.auth.sso.get_settings", return_value=mock_settings):
        with pytest.raises(HTTPException) as exc_info:
            await get_current_user(request)
    assert exc_info.value.status_code == 503
    assert "sso_not_configured" in str(exc_info.value.detail)


@pytest.mark.asyncio
async def test_jwt_rejected_when_jwks_configured_but_no_audience():
    """When JWKS URL is set but sso_audience is missing, JWT must also be rejected (no unverified decode)."""
    from fastapi import HTTPException
    token = _make_jwt({"roles": ["gateway_admin"], "name": "Attacker"})
    request = _make_request(email="attacker@evil.com", auth_header=f"Bearer {token}", client_ip="172.18.0.3")

    mock_settings = _mock_settings(trusted_proxy_ips="172.18.0.3")
    mock_settings.sso_jwks_url = "https://login.microsoftonline.com/tenant/discovery/v2.0/keys"
    mock_settings.sso_audience = None  # audience not set

    mock_jwks = MagicMock()

    with patch("app.auth.sso.get_settings", return_value=mock_settings):
        with patch("app.auth.sso._get_jwks_client", return_value=mock_jwks):
            with pytest.raises(HTTPException) as exc_info:
                await get_current_user(request)
    assert exc_info.value.status_code == 503
    assert "sso_not_configured" in str(exc_info.value.detail)


# --- Security: FIND-002 — no TRUSTED_PROXY_IPS means SSO headers must be rejected ---

@pytest.mark.asyncio
async def test_sso_header_rejected_when_no_trusted_proxy_configured_admin_attempt():
    """FIND-002: An attacker sending X-Auth-Request-Email when TRUSTED_PROXY_IPS is unconfigured must be blocked."""
    from fastapi import HTTPException
    request = _make_request(email="admin@company.com", client_ip="192.168.1.100")

    with patch("app.auth.sso.get_settings", return_value=_mock_settings(trusted_proxy_ips=None)):
        with pytest.raises(HTTPException) as exc_info:
            await get_current_user(request)
    assert exc_info.value.status_code == 403
    assert "proxy_not_trusted" in str(exc_info.value.detail)


@pytest.mark.asyncio
async def test_no_sso_header_and_no_trusted_proxy_raises_401():
    """When TRUSTED_PROXY_IPS is not set and no SSO header is present, should get 401 (not 403)."""
    from fastapi import HTTPException
    request = _make_request(email=None, client_ip="10.0.0.1")

    with patch("app.auth.sso.get_settings", return_value=_mock_settings(trusted_proxy_ips=None)):
        with pytest.raises(HTTPException) as exc_info:
            await get_current_user(request)
    assert exc_info.value.status_code == 401


# --- T11: podvrzeny nebo propadly token se ODMITA, nepada na mapovani e-mailu ---


@pytest.mark.asyncio
async def test_t11_token_s_neplatnym_podpisem_je_401():
    """Token podepsany cizim klicem NESMI vest ke stejnym pravum jako platny."""
    from fastapi import HTTPException

    request = _make_request(
        email="admin@company.com", auth_header="Bearer podvrzeny", client_ip="172.18.0.3"
    )

    mock_signing_key = MagicMock()
    mock_signing_key.key = "fake-key"
    mock_jwks = MagicMock()
    mock_jwks.get_signing_key_from_jwt.return_value = mock_signing_key

    mock_settings = _mock_settings(trusted_proxy_ips="172.18.0.3")
    mock_settings.sso_jwks_url = "https://login.microsoftonline.com/tenant/discovery/v2.0/keys"
    mock_settings.sso_audience = "api://gateway"

    with patch("app.auth.sso.get_settings", return_value=mock_settings), \
         patch("app.auth.sso._get_jwks_client", return_value=mock_jwks), \
         patch("app.auth.sso.jwt.decode", side_effect=jwt.InvalidSignatureError("bad sig")), \
         patch("app.auth.sso._ADMIN_EMAILS", {"admin@company.com"}), \
         patch("app.alerting.service.fire_alert", new_callable=lambda: _AsyncNoop()):
        with pytest.raises(HTTPException) as exc:
            await get_current_user(request)

    assert exc.value.status_code == 401
    assert exc.value.detail["error"]["code"] == "invalid_token"


@pytest.mark.asyncio
async def test_t11_propadly_token_je_401():
    """Propadly token nesmi dal otevirat admin prava pres e-mailovy seznam."""
    from fastapi import HTTPException

    request = _make_request(
        email="admin@company.com", auth_header="Bearer propadly", client_ip="172.18.0.3"
    )

    mock_signing_key = MagicMock()
    mock_signing_key.key = "fake-key"
    mock_jwks = MagicMock()
    mock_jwks.get_signing_key_from_jwt.return_value = mock_signing_key

    mock_settings = _mock_settings(trusted_proxy_ips="172.18.0.3")
    mock_settings.sso_jwks_url = "https://login.microsoftonline.com/tenant/discovery/v2.0/keys"
    mock_settings.sso_audience = "api://gateway"

    with patch("app.auth.sso.get_settings", return_value=mock_settings), \
         patch("app.auth.sso._get_jwks_client", return_value=mock_jwks), \
         patch("app.auth.sso.jwt.decode", side_effect=jwt.ExpiredSignatureError("expired")), \
         patch("app.auth.sso._ADMIN_EMAILS", {"admin@company.com"}), \
         patch("app.alerting.service.fire_alert", new_callable=lambda: _AsyncNoop()):
        with pytest.raises(HTTPException) as exc:
            await get_current_user(request)

    assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_t11_jina_audience_dal_pada_na_mapovani_emailu():
    """Nonregrese: „tohle neni token pro nas" ZUSTAVA fallbackem, jinak se rozbije admin UI.

    Perimetr je oauth2-proxy a ten v auth_request rezimu hlavicku `Authorization`
    nepredava spolehlive — proto se kvuli nepouzitelnemu tokenu session nezahazuje.
    """
    mock_signing_key = MagicMock()
    mock_signing_key.key = "fake-key"
    mock_jwks = MagicMock()
    mock_jwks.get_signing_key_from_jwt.return_value = mock_signing_key

    request = _make_request(
        email="admin@company.com", auth_header="Bearer cizi-audience", client_ip="172.18.0.3"
    )

    mock_settings = _mock_settings(trusted_proxy_ips="172.18.0.3")
    mock_settings.sso_jwks_url = "https://login.microsoftonline.com/tenant/discovery/v2.0/keys"
    mock_settings.sso_audience = "api://gateway"

    with patch("app.auth.sso.get_settings", return_value=mock_settings), \
         patch("app.auth.sso._get_jwks_client", return_value=mock_jwks), \
         patch("app.auth.sso.jwt.decode", side_effect=jwt.InvalidAudienceError("wrong aud")), \
         patch("app.auth.sso._ADMIN_EMAILS", {"admin@company.com"}):
        user = await get_current_user(request)

    assert user.email == "admin@company.com"
    assert "gateway_admin" in user.roles


class _AsyncNoop:
    """Zastupce `fire_alert` — alert se pri odmitnuti vystreli, ale v testu nic neposila."""

    async def __call__(self, *args, **kwargs):
        return None
