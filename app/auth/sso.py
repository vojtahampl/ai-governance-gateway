"""
SSO authentication via oauth2-proxy + Microsoft Entra ID.

oauth2-proxy handles OIDC login + MFA. After authentication, nginx forwards
the request to gateway with identity headers set by auth_request_set directives.

Role resolution strategy (in order):
1. Entra App Roles from id_token (if Authorization header is passed through)
2. Fallback: configured admin email list via GATEWAY_ADMIN_EMAILS env var

Security: when TRUSTED_PROXY_IPS is configured, only requests from those IPs
are allowed to carry SSO identity headers. This prevents other Docker containers
from forging admin identity by sending X-Auth-Request-Email directly.
"""
import logging
import os
from dataclasses import dataclass, field

import jwt
from fastapi import Depends, HTTPException, Request
from jwt import PyJWKClient

from app.config.settings import get_settings

logger = logging.getLogger(__name__)

# Email-based role mapping (env var fallback when Entra App Roles are unavailable).
# All authenticated users automatically get gateway_user.
def _parse_email_list(env_var: str) -> set[str]:
    val = os.environ.get(env_var, "")
    return {e.strip().lower() for e in val.split(",") if e.strip()} if val else set()

_ADMIN_EMAILS: set[str] = _parse_email_list("GATEWAY_ADMIN_EMAILS")
_DLP_ADMIN_EMAILS: set[str] = _parse_email_list("GATEWAY_DLP_ADMIN_EMAILS")
_RATE_LIMIT_ADMIN_EMAILS: set[str] = _parse_email_list("GATEWAY_RATE_LIMIT_ADMIN_EMAILS")
_VIEWER_EMAILS: set[str] = _parse_email_list("GATEWAY_VIEWER_EMAILS")
_APPROVER_EMAILS: set[str] = _parse_email_list("GATEWAY_APPROVER_EMAILS")

# JWKS client for JWT signature verification (lazy-initialized, cached internally by PyJWT)
_jwks_client: PyJWKClient | None = None


def _get_jwks_client() -> PyJWKClient | None:
    """Get or create JWKS client for Entra ID token verification."""
    global _jwks_client
    if _jwks_client is not None:
        return _jwks_client
    settings = get_settings()
    jwks_url = settings.sso_jwks_url
    if not jwks_url or not isinstance(jwks_url, str):
        return None
    _jwks_client = PyJWKClient(jwks_url, cache_keys=True)
    return _jwks_client


def _resolve_roles(email: str) -> list[str]:
    """Resolve roles from configured email lists (env var fallback for Entra App Roles)."""
    roles = ["gateway_user"]  # all authenticated users are at least gateway_user
    lower = email.lower()
    if lower in _ADMIN_EMAILS:
        roles.append("gateway_admin")
    if lower in _DLP_ADMIN_EMAILS:
        roles.append("dlp_admin")
    if lower in _RATE_LIMIT_ADMIN_EMAILS:
        roles.append("rate_limit_admin")
    if lower in _VIEWER_EMAILS:
        roles.append("config_viewer")
    if lower in _APPROVER_EMAILS:
        roles.append("config_approver")
    return roles


@dataclass
class SSOUser:
    email: str
    name: str | None = None
    roles: list[str] = field(default_factory=list)

    @property
    def is_admin(self) -> bool:
        return "gateway_admin" in self.roles


async def get_current_user(request: Request) -> SSOUser:
    """Extract user identity from oauth2-proxy headers + id_token.

    Headers set by nginx auth_request_set after oauth2-proxy auth subrequest:
      - X-Auth-Request-Email: user email (from preferred_username claim)
      - Authorization: Bearer <id_token> (if PASS_AUTHORIZATION_HEADER=true)
    """
    # Validate request comes from trusted proxy (CWE-345 mitigation)
    settings = get_settings()
    client_ip = request.client.host if request.client else None
    if settings.trusted_proxy_ips:
        import ipaddress
        raw = [ip.strip() for ip in settings.trusted_proxy_ips.split(",") if ip.strip()]
        networks = []
        for entry in raw:
            try:
                networks.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                networks.append(ipaddress.ip_network(f"{entry}/32", strict=False))
        client_addr = ipaddress.ip_address(client_ip) if client_ip else None
        if client_addr is None or not any(client_addr in net for net in networks):
            allowed = raw
            logger.warning(
                "SSO header from untrusted IP %s (allowed: %s)",
                client_ip, allowed,
            )
            from app.alerting.service import fire_alert
            await fire_alert("auth_failure", {"client_ip": client_ip, "reason": "untrusted_proxy"})
            raise HTTPException(
                status_code=403,
                detail={"error": {"code": "untrusted_proxy", "message": "SSO headers rejected from this source"}},
            )
    elif request.headers.get("X-Auth-Request-Email"):
        # TRUSTED_PROXY_IPS not configured but SSO header is present — any proxy can forge identity
        logger.warning(
            "SECURITY: SSO header 'X-Auth-Request-Email' received from %s but TRUSTED_PROXY_IPS is not configured — rejecting to prevent identity forgery",
            client_ip,
        )
        from app.alerting.service import fire_alert
        await fire_alert("auth_failure", {"client_ip": client_ip, "reason": "proxy_not_trusted"})
        raise HTTPException(
            status_code=403,
            detail={"error": {"code": "proxy_not_trusted", "message": "SSO not configured: TRUSTED_PROXY_IPS must be set to accept SSO headers"}},
        )

    email = request.headers.get("X-Auth-Request-Email")
    if not email:
        raise HTTPException(
            status_code=401,
            detail={"error": {"code": "not_authenticated", "message": "SSO authentication required"}},
        )

    # Extract roles from id_token (Entra includes 'roles' claim for App Roles)
    name = None
    roles: list[str] = []

    # Try to extract roles from id_token passed via Authorization header
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header[7:]
        jwks_client = _get_jwks_client()
        try:
            if jwks_client and settings.sso_audience:
                # Fail-hard: require SSO_ISSUER in production
                if settings.environment == "production" and not settings.sso_issuer:
                    logger.error("SSO JWT rejected: SSO_ISSUER not configured in production — issuer verification is required")
                    from app.alerting.service import fire_alert
                    await fire_alert("auth_failure", {"client_ip": client_ip, "reason": "issuer_not_configured"})
                    raise HTTPException(
                        status_code=503,
                        detail={"error": {"code": "sso_not_configured", "message": "SSO not configured: SSO_ISSUER required for production JWT verification"}},
                    )
                # Verify JWT signature via Entra ID JWKS
                signing_key = jwks_client.get_signing_key_from_jwt(token)
                claims = jwt.decode(
                    token,
                    signing_key.key,
                    algorithms=["RS256"],
                    audience=settings.sso_audience,
                    issuer=settings.sso_issuer if settings.sso_issuer else None,
                    options={"verify_exp": True, "verify_iss": bool(settings.sso_issuer)},
                )
            else:
                # No JWKS URL configured — refuse to process JWT without signature verification
                logger.error("SSO JWT rejected: JWKS URL is not configured, cannot verify token signature")
                from app.alerting.service import fire_alert
                await fire_alert("auth_failure", {"client_ip": client_ip, "reason": "jwks_not_configured"})
                raise HTTPException(
                    status_code=503,
                    detail={"error": {"code": "sso_not_configured", "message": "SSO not configured: JWKS URL required for JWT verification"}},
                )
            # GL3: bind the token-derived privileges to the identity the proxy
            # asserted. The id_token's roles claim is only trustworthy for the
            # subject that token was issued to — if the proxy set
            # X-Auth-Request-Email to a DIFFERENT principal, the token belongs to
            # someone else and must not lend its roles (or its name) to this
            # request. Without this check a caller could pair a valid low-signal
            # header identity with a high-privilege token from another account,
            # or attribute a privileged action to a victim's email in the audit
            # log. We compare against the email-shaped claims Entra/Keycloak/Okta
            # emit (preferred_username/upn/email); `sub` is deliberately excluded
            # because it is an opaque pairwise id, not comparable to the email
            # header, and including it would reject every token that carries sub
            # but no email claim.
            identity_claims = ("email", "preferred_username", "upn", "unique_name")
            token_identities = {
                str(claims[c]).strip().lower()
                for c in identity_claims
                if claims.get(c)
            }
            if token_identities and email.lower() not in token_identities:
                logger.warning(
                    "SSO JWT ODMITNUT: hlavicka X-Auth-Request-Email=%s neodpovida "
                    "identite v tokenu %s — token patri jinemu subjektu",
                    email, sorted(token_identities),
                )
                from app.alerting.service import fire_alert
                await fire_alert("auth_failure", {
                    "client_ip": client_ip,
                    "reason": "identity_mismatch",
                    "header_email": email,
                })
                raise HTTPException(
                    status_code=403,
                    detail={"error": {"code": "identity_mismatch", "message": "Token subject does not match the authenticated identity"}},
                )

            # Claim path is configurable (POZ-03): Entra "roles",
            # Keycloak "realm_access.roles", Okta "groups".
            from app.auth.claims import claim_values

            roles = claim_values(claims, settings.sso_roles_claim)
            name = claims.get("name")
        except HTTPException:
            raise
        except (jwt.InvalidSignatureError, jwt.ExpiredSignatureError) as e:
            # T11: tohle NENI "token pro nas nesedi", to je token, ktery nekdo
            # podepsal cizim klicem nebo ktery uz neplati. Drive se oboji zalogovalo
            # jako varovani a role se dopocitaly z e-mailu v hlavicce od proxy —
            # podvrzeny token tedy vedl ke STEJNYM pravum jako platny a jediny rozdil
            # byl jeden radek v logu. Dnes se pozadavek odmita.
            logger.warning(
                "SSO JWT ODMITNUT pro %s: %s — podpis nebo platnost tokenu neobstaly",
                email, type(e).__name__,
            )
            from app.alerting.service import fire_alert
            await fire_alert("auth_failure", {
                "client_ip": client_ip,
                "reason": "jwt_signature_or_expiry_invalid",
                "detail": type(e).__name__,
            })
            raise HTTPException(
                status_code=401,
                detail={"error": {"code": "invalid_token", "message": "Token signature or expiry is not valid"}},
            ) from e
        except (jwt.DecodeError, jwt.InvalidTokenError) as e:
            # Sem patri „tohle neni token pro nas" (jina audience, jiny format).
            # Perimetr je oauth2-proxy, ktery hlavicku `Authorization` v auth_request
            # rezimu nepredava spolehlive, takze zahodit kvuli tomu session by
            # znamenalo rozbit admin UI. Role se proto dal resolvuji z e-mailu.
            logger.warning(
                "id_token pro %s nelze pouzit: %s — padam na mapovani podle e-mailu",
                email, type(e).__name__,
            )
        except Exception as e:
            logger.warning("JWKS unavailable for %s: %s — falling back to role mapping", email, e)

    # Fallback: resolve roles from configured admin email list.
    # oauth2-proxy auth_request mode does not reliably pass id_token through nginx,
    # so we maintain an explicit admin list as the primary role source.
    if not roles:
        roles = _resolve_roles(email)

    if not roles:
        logger.warning("No roles found for %s — user will have minimal access", email)

    return SSOUser(email=email, name=name, roles=roles)


def require_role(*allowed_roles: str):
    """FastAPI dependency: require at least one of the specified Entra App Roles."""
    async def _check(user: SSOUser = Depends(get_current_user)) -> SSOUser:
        if not any(role in user.roles for role in allowed_roles):
            raise HTTPException(
                status_code=403,
                detail={
                    "error": {
                        "code": "insufficient_role",
                        "message": f"Required role: {' or '.join(allowed_roles)}",
                    }
                },
            )
        return user
    return _check
