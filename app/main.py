import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware

from app.api.v1 import (
    admin,
    admin_agent_registrations,
    admin_alert_rules,
    admin_alerting,
    admin_approvals,
    admin_audit,
    admin_auth,
    admin_client_credentials,
    admin_clients,
    admin_compliance,
    admin_config_status,
    admin_containment,
    admin_dlp,
    admin_dlp_stats,
    admin_mcp,
    admin_metrics_token,
    admin_providers,
    admin_rate_limits,
    admin_security_config,
    chat,
    conversations,
    dashboard,
    health,
    models,
    posture,
)
from app.config.settings import get_settings
from app.exceptions import ContainmentError
from app.mcp.proxy import router as mcp_proxy_router
from app.observability.logging import configure_logging
from app.observability.metrics import setup_metrics

_CSRF_MUTATION_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_CSRF_EXEMPT_PATHS = {"/v1/chat/completions", "/metrics"}
_CSRF_EXEMPT_PREFIXES = ("/v1/mcp/",)  # MCP proxy uses Bearer auth, not CSRF tokens


class CSRFMiddleware(BaseHTTPMiddleware):
    """Reject mutation requests without X-Requested-With header (CSRF protection)."""

    async def dispatch(self, request: Request, call_next):
        if (
            request.method in _CSRF_MUTATION_METHODS
            and request.url.path not in _CSRF_EXEMPT_PATHS
            and not any(request.url.path.startswith(p) for p in _CSRF_EXEMPT_PREFIXES)
        ):
            if request.headers.get("X-Requested-With") != "XMLHttpRequest":
                return JSONResponse(
                    status_code=403,
                    content={"error": {"code": "csrf_rejected", "message": "Missing X-Requested-With header"}},
                )
        return await call_next(request)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)

        # Fire-and-forget audit log for admin GET requests
        if request.method == "GET" and request.url.path.startswith("/v1/admin/"):
            from app.audit.admin_read_audit import log_admin_read
            await log_admin_read(request)

        settings = get_settings()

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"

        # M-001: Content-Security-Policy — assets are vendored (same origin, no CDN).
        # /api-docs uses Swagger UI from CDN (jsdelivr.net) — allow CDN only for that path.
        # 'unsafe-eval' is required by Alpine.js 3 which uses new Function() to evaluate x-* expressions.
        if request.url.path == "/api-docs":
            response.headers["Content-Security-Policy"] = (
                "default-src 'self' https://cdn.jsdelivr.net; "
                "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "img-src 'self' data: https://cdn.jsdelivr.net; "
                "connect-src 'self'; "
                "font-src 'self' https://cdn.jsdelivr.net; "
                "frame-ancestors 'none';"
            )
        else:
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; "
                "script-src 'self' 'unsafe-eval'; "
                "style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; "
                "connect-src 'self'; "
                "font-src 'self'; "
                "frame-ancestors 'none';"
            )

        # S-001: HSTS — only on HTTPS (production)
        if settings.environment == "production" and request.url.scheme == "https":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

        return response


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    configure_logging(settings.log_level)

    logger = logging.getLogger(__name__)
    logger.info(
        "AI Governance Gateway starting",
        extra={"environment": settings.environment, "version": settings.app_version},
    )

    if not settings.openai_api_key and not settings.anthropic_api_key:
        logger.warning("No provider API keys configured — no models will be available")

    if settings.environment == "production" and not settings.trusted_proxy_ips:
        logger.error(
            "SECURITY: TRUSTED_PROXY_IPS not configured in production mode. "
            "SSO identity headers (X-Auth-Request-Email) can be forged from any source. "
            "Set TRUSTED_PROXY_IPS to the oauth2-proxy container IP to mitigate."
        )

    if settings.environment == "production" and not settings.sso_jwks_url:
        logger.warning(
            "SSO_JWKS_URL not configured — JWT id_tokens will be decoded without signature verification. "
            "Set SSO_JWKS_URL to the Entra ID JWKS endpoint for production security."
        )

    if settings.environment == "production" and settings.sso_jwks_url and not settings.sso_issuer:
        # Puvodni zneni tvrdilo „tokens from any Entra tenant will be accepted".
        # To neplati: `get_current_user` v produkci bez `SSO_ISSUER` JWT odmitne
        # (503), takze se nic cizi nepriijme — ale ta cesta se tim UZAVRE.
        # Hlaseni, ktere nadhodnocuje dopad, se cte stejne spatne jako to, ktere
        # ho zamlcuje: podle prvniho by se hledal unik, ktery neexistuje.
        logger.error(
            "SECURITY: SSO_ISSUER not configured in production mode. "
            "JWT id_tokens will be REFUSED (503) because the issuer cannot be verified — "
            "role resolution falls back to the admin e-mail list. "
            "Set SSO_ISSUER to https://login.microsoftonline.com/{tenant}/v2.0"
        )

    # Seed DLP rules from hardcoded patterns (idempotent — ON CONFLICT DO NOTHING)
    try:
        from app.admin_config.dlp_service import seed_dlp_rules
        from app.database import get_session_factory

        async with get_session_factory()() as db:
            seed_count = await seed_dlp_rules(db, admin_email="system")
            if seed_count > 0:
                logger.info("Seeded %d DLP rules from patterns.py", seed_count)
    except Exception as e:
        logger.warning("DLP rule seed failed (non-fatal, env fallback active): %s", e)

    # Pre-warm health cache so the first frontend /health request returns immediately from cache.
    asyncio.create_task(_warmup_health_cache())

    # Start threshold alert checker (background task)
    asyncio.create_task(_start_threshold_checker())

    # Start background health poller (persists provider status every 5 min)
    asyncio.create_task(_start_health_poller())

    # Start retention purge task (deletes aged rows every 6 hours)
    asyncio.create_task(_start_retention_purge())
    # Externi kotva auditniho retezce — bez ni je tamper evidence silna jen proti
    # aplikaci, ne proti nekomu, kdo ma zapis do DB i HMAC klic.
    asyncio.create_task(_start_audit_checkpoints())

    # Start SIEM log forwarder (if configured)
    asyncio.create_task(_start_siem_forwarder())

    # Start anomaly detector (behavioral baseline monitoring)
    asyncio.create_task(_start_anomaly_detector())

    yield

    logger.info("AI Governance Gateway shutting down")


async def _start_threshold_checker() -> None:
    """Background task: evaluate threshold alert rules every 60s."""
    try:
        from app.alerting.threshold_checker import start_threshold_checker
        await start_threshold_checker()
    except Exception as e:
        logging.getLogger(__name__).warning("Threshold checker failed to start: %s", e)


async def _start_health_poller() -> None:
    """Background task: poll provider health every 5 min and persist to DB."""
    try:
        from app.observability.health_poller import start_health_poller
        await start_health_poller()
    except Exception as e:
        logging.getLogger(__name__).warning("Health poller failed to start: %s", e)


async def _start_audit_checkpoints() -> None:
    try:
        from app.audit.checkpoint import start_checkpoint_task

        await start_checkpoint_task()
    except Exception:
        logging.getLogger(__name__).critical(
            "Audit checkpoint task could not start — chain has no external anchor",
            exc_info=True,
        )


async def _start_retention_purge() -> None:
    """Background task: purge aged rows from audit/usage tables every 6 hours."""
    try:
        from app.retention.purge import start_retention_purge
        await start_retention_purge()
    except Exception as e:
        logging.getLogger(__name__).warning("Retention purge failed to start: %s", e)


async def _start_siem_forwarder() -> None:
    """Background task: forward audit records to external SIEM."""
    try:
        from app.observability.siem_forwarder import start_siem_forwarder
        await start_siem_forwarder()
    except Exception as e:
        logging.getLogger(__name__).warning("SIEM forwarder failed to start: %s", e)


async def _start_anomaly_detector() -> None:
    try:
        from app.observability.anomaly import start_anomaly_detector
        await start_anomaly_detector()
    except Exception as e:
        logging.getLogger(__name__).warning("Anomaly detector failed to start: %s", e)


async def _warmup_health_cache() -> None:
    """Background task: pre-warm provider health cache on startup so the first /health request is fast."""
    try:
        from app.adapters.registry import get_adapter_registry
        from app.observability.health_cache import get_provider_status
        registry = get_adapter_registry()
        if registry:
            await asyncio.gather(
                *[get_provider_status(name, adapter) for name, adapter in registry.items()],
                return_exceptions=True,
            )
            logging.getLogger(__name__).debug("Health cache pre-warmed for %d provider(s)", len(registry))
    except Exception as e:
        logging.getLogger(__name__).warning("Health cache pre-warm failed (non-fatal): %s", e)


def create_app() -> FastAPI:
    settings = get_settings()

    app = FastAPI(
        title="AI Governance Gateway",
        lifespan=lifespan,
        version=settings.app_version,
        docs_url="/docs" if settings.environment != "production" else None,
        redoc_url=None,
    )

    # M-005: CORS — wildcard + allow_credentials=True is forbidden by spec and rejected by browsers.
    # Empty config (the secure default) means NO CORS middleware: same-origin
    # admin UI and server-to-server API clients need none, and a header that
    # is absent cannot be misconfigured.
    origins = [o.strip() for o in settings.cors_allowed_origins.split(",") if o.strip()]
    if origins:
        wildcard = "*" in origins
        app.add_middleware(
            CORSMiddleware,
            allow_origins=origins,
            allow_credentials=not wildcard,  # credentials forbidden with wildcard per RFC/browsers
            allow_methods=["GET", "POST"],
            allow_headers=["Authorization", "Content-Type", "X-Requested-With"],
        )

    # Security headers (applied to all responses)
    app.add_middleware(SecurityHeadersMiddleware)

    # CSRF protection — reject mutations without X-Requested-With header
    app.add_middleware(CSRFMiddleware)

    # Static vendor assets (vendored for SRI/CSP compliance)
    # Serve with no-cache so browsers always revalidate on deploy.
    from starlette.middleware.base import BaseHTTPMiddleware

    class NoCacheStaticMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request, call_next):
            response = await call_next(request)
            if request.url.path.startswith("/static/"):
                response.headers["Cache-Control"] = "no-cache, must-revalidate"
            return response

    app.add_middleware(NoCacheStaticMiddleware)

    app.mount(
        "/static",
        StaticFiles(directory="app/static"),
        name="static",
    )

    # Routers
    app.include_router(health.router, tags=["health"])
    app.include_router(chat.router, prefix="/v1", tags=["chat"])
    app.include_router(models.router, prefix="/v1", tags=["models"])
    app.include_router(admin_auth.router, tags=["admin-auth"])
    app.include_router(admin.router, tags=["admin"])
    app.include_router(admin_agent_registrations.router, tags=["admin-agent-registrations"])
    app.include_router(admin_containment.router, tags=["admin-containment"])
    app.include_router(admin_metrics_token.router, tags=["admin-metrics-token"])
    # Posture feedy pro agentspm (ADR-0002/0004). Vlastni autentizace
    # (OIDC posture-reader), zadny prefix /v1 — cesty urcuje kontrakt.
    app.include_router(posture.router, tags=["posture"])
    app.include_router(admin_client_credentials.router, tags=["admin-client-credentials"])
    app.include_router(admin_clients.router, tags=["admin-clients"])
    app.include_router(admin_dlp.router, tags=["admin-dlp"])
    app.include_router(admin_dlp_stats.router, tags=["admin-dlp-stats"])
    app.include_router(admin_rate_limits.router, tags=["admin-rate-limits"])
    app.include_router(admin_audit.router, tags=["admin-audit"])
    app.include_router(admin_config_status.router, tags=["admin-config"])
    app.include_router(admin_security_config.router, tags=["admin-security"])
    app.include_router(admin_alerting.router, tags=["admin-alerting"])
    app.include_router(admin_alert_rules.router, tags=["admin-alert-rules"])
    app.include_router(admin_compliance.router, tags=["admin-compliance"])
    app.include_router(admin_approvals.router, tags=["admin-approvals"])
    app.include_router(admin_providers.router, tags=["admin-providers"])
    app.include_router(dashboard.router, tags=["dashboard"])
    app.include_router(conversations.router, tags=["conversations"])
    app.include_router(mcp_proxy_router, prefix="/v1", tags=["mcp-proxy"])
    app.include_router(admin_mcp.router, tags=["admin-mcp"])

    # Prometheus metrics — custom lightweight middleware (replaces broken prometheus_fastapi_instrumentator)
    setup_metrics(app, metrics_token=settings.metrics_token)

    # Public API docs for third-party integrators — filtered OpenAPI spec + Swagger UI.
    # Only exposes the three public endpoints: /health, /v1/chat/completions, /v1/models.
    # Admin endpoints are intentionally excluded from this spec.
    @app.get("/openapi-public.json", include_in_schema=False)
    async def public_openapi():
        import copy
        full = app.openapi()
        public_paths = {"/health", "/v1/chat/completions", "/v1/models"}
        schema = copy.deepcopy(full)
        schema["paths"] = {p: v for p, v in full["paths"].items() if p in public_paths}

        # Remove raw 'authorization' header parameters — replaced by the BearerAuth security scheme
        # so Swagger UI shows a proper "Authorize" button instead of a raw text input.
        auth_endpoints = {"/v1/chat/completions", "/v1/models"}
        for path, path_item in schema["paths"].items():
            for op in path_item.values():
                if not isinstance(op, dict):
                    continue
                if "parameters" in op:
                    op["parameters"] = [
                        p for p in op["parameters"]
                        if not (p.get("in") == "header" and p.get("name", "").lower() == "authorization")
                    ]
                if path in auth_endpoints:
                    op["security"] = [{"BearerAuth": []}]

        # Collect only $ref schema names used by the public paths (no leaked admin schemas)
        all_schemas = full.get("components", {}).get("schemas", {})
        refs: set[str] = set()
        def _collect_refs(obj):
            if isinstance(obj, dict):
                if "$ref" in obj:
                    refs.add(obj["$ref"].split("/")[-1])
                for v in obj.values():
                    _collect_refs(v)
            elif isinstance(obj, list):
                for item in obj:
                    _collect_refs(item)
        _collect_refs(schema["paths"])
        visited: set[str] = set()
        queue = list(refs)
        while queue:
            name = queue.pop()
            if name in visited or name not in all_schemas:
                continue
            visited.add(name)
            _collect_refs(all_schemas[name])
            queue.extend(refs - visited)

        schema["components"] = {
            "schemas": {k: v for k, v in all_schemas.items() if k in visited},
            "securitySchemes": {
                "BearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "API Key",
                    "description": (
                        "Enter your API key in the format `gw-xxxxxxxxx`. "
                        "Obtain a key from your gateway operator via the Admin UI."
                    ),
                }
            },
        }

        schema["info"] = {
            "title": "AI Governance Gateway — Public API",
            "version": full["info"]["version"],
            "description": (
                "API for integrating third-party applications (chatbots, custom UIs) "
                "with the AI Governance Gateway.\n\n"
                "## Authentication\n\n"
                "All endpoints except `/health` require a Bearer token issued by your operator. "
                "Click **Authorize** and enter your key in the format `gw-xxxxxxxxx`.\n\n"
                "```\nAuthorization: Bearer gw-your-api-key\n```\n\n"
                "## Rate Limits\n\n"
                "Limits depend on your assigned policy tier:\n\n"
                "| Tier | RPM | Tokens / day |\n"
                "|------|-----|--------------|\n"
                "| restricted | 10 | 50 000 |\n"
                "| standard | 60 | 500 000 |\n"
                "| premium | 300 | 5 000 000 |\n\n"
                "When a limit is exceeded the gateway returns `429 Too Many Requests` "
                "with a `Retry-After` header indicating seconds to wait."
            ),
        }
        schema["servers"] = [{"url": "/", "description": "This gateway"}]
        return JSONResponse(schema)

    @app.get("/api-docs", include_in_schema=False)
    async def public_api_docs():
        from fastapi.openapi.docs import get_swagger_ui_html
        return get_swagger_ui_html(
            openapi_url="/openapi-public.json",
            title="AI Governance Gateway — API Docs",
            swagger_favicon_url="",
        )

    # Root redirect to admin UI
    @app.get("/", include_in_schema=False)
    async def root_redirect():
        return RedirectResponse(url="/admin")

    # Admin UI — no-store to prevent browser from caching stale HTML with old asset references.
    # SPA uses hash-based routing (#dashboard, #playground, etc.).
    # Old path-based URLs (/admin/dashboard) are redirected to hash equivalents.
    # IMPORTANT: this catch-all must be registered AFTER all API routers to avoid
    # shadowing /v1/admin/* endpoints (different prefix, but order still matters).
    path_to_hash = {
        "dashboard": "#dashboard",
        "playground": "#playground",
        "status": "#status",
        "clients": "#clients",
    }

    @app.get("/admin", include_in_schema=False)
    @app.get("/admin/", include_in_schema=False)
    async def serve_admin_ui():
        html = Path("app/static/admin/index.html").read_text()
        return HTMLResponse(content=html, headers={"Cache-Control": "no-store"})

    @app.get("/admin/{path:path}", include_in_schema=False)
    async def serve_admin_ui_path(path: str = ""):
        # Redirect old path-based routes to hash-based routes
        hash_fragment = path_to_hash.get(path.strip("/"))
        if hash_fragment:
            return RedirectResponse(url=f"/admin{hash_fragment}")
        html = Path("app/static/admin/index.html").read_text()
        return HTMLResponse(content=html, headers={"Cache-Control": "no-store"})

    # Containment is a distinct, non-error state (valid client, operator-limited
    # service) and must surface as 503 service_contained on EVERY path, not 500
    # via the catch-all (audit 2G1).
    @app.exception_handler(ContainmentError)
    async def containment_exception_handler(request: Request, exc: ContainmentError):
        return JSONResponse(
            status_code=503,
            content={
                "error": {
                    "code": "service_contained",
                    "message": str(exc),
                    "reason": exc.reason,
                }
            },
        )

    # Global exception handler
    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        logger = logging.getLogger(__name__)
        logger.exception("Unhandled exception on %s %s", request.method, request.url.path)
        return JSONResponse(
            status_code=500,
            content={"error": {"code": "internal_error", "message": "An internal error occurred", "request_id": ""}},
        )

    return app


app = create_app()
