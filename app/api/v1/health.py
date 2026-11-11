import asyncio
import logging

from fastapi import APIRouter, Query
from pydantic import BaseModel, Field
from sqlalchemy import text

from app.adapters.base import ProviderStatus
from app.adapters.registry import get_adapter_registry
from app.config.settings import get_settings
from app.observability.health_cache import get_provider_status

logger = logging.getLogger(__name__)
router = APIRouter()


class HealthResponse(BaseModel):
    status: str = Field(..., description="Overall gateway status. `ok` — all providers reachable. `degraded` — one or more providers unreachable, gateway still functional. `critical` — database unavailable, all requests will fail.")
    version: str = Field(..., description="Gateway version string. Empty in production.")
    environment: str = Field(..., description="Deployment environment (`development`, `staging`, `production`). Empty in production.")
    providers: dict[str, str] = Field(..., description="Per-provider connectivity status. Keys are provider names, values are `reachable` or `unreachable`.")


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Gateway Health",
    description=(
        "Returns the operational status of the gateway and its configured AI providers. "
        "No authentication required.\n\n"
        "**Status values:**\n"
        "- `ok` — all providers reachable\n"
        "- `degraded` — one or more providers unreachable, gateway still functional\n"
        "- `critical` — database unavailable, gateway cannot process requests\n\n"
        "Returns `503` when status is `critical`."
    ),
)
async def health_check():
    settings = get_settings()
    registry = get_adapter_registry()

    # Provider statuses: prefer persisted health poller data, fall back to live check
    from app.observability.health_poller import get_latest_provider_statuses
    try:
        persisted = await get_latest_provider_statuses()
    except Exception:
        persisted = {}

    async def check_provider(name: str, adapter) -> tuple[str, str]:
        # Use persisted status if available
        if name in persisted:
            return name, persisted[name]
        # Fall back to live check (e.g. first startup before poller runs)
        try:
            async with asyncio.timeout(settings.health_check_timeout_seconds):
                status = await get_provider_status(name, adapter)
                return name, status.value
        except Exception:
            return name, ProviderStatus.UNREACHABLE.value

    tasks = [check_provider(name, adapter) for name, adapter in registry.items()]
    results = await asyncio.gather(*tasks)
    providers = dict(results)

    # Check database connectivity
    db_ok = await _check_database()

    if not db_ok:
        overall_status = "critical"
    elif all(v == "reachable" for v in providers.values()):
        overall_status = "ok"
    else:
        overall_status = "degraded"

    from fastapi.responses import JSONResponse
    if settings.environment == "production":
        response_body = HealthResponse(
            status=overall_status,
            version="",
            environment="",
            providers={name: ("ok" if s == "reachable" else "error") for name, s in providers.items()},
        )
    else:
        response_body = HealthResponse(
            status=overall_status,
            version=settings.app_version,
            environment=settings.environment,
            providers=providers,
        )

    status_code = 503 if overall_status == "critical" else 200
    return JSONResponse(content=response_body.model_dump(), status_code=status_code)


@router.get(
    "/privacy-notice",
    summary="GDPR Privacy Notice",
    description="Public GDPR Art. 13 privacy notice. No authentication required.",
)
async def get_privacy_notice(
    layer: str = Query(default="full", pattern="^(summary|full|purposes)$"),
):
    """Public GDPR Art. 13 privacy notice — no authentication required."""
    from sqlalchemy import select as sa_select

    from app.admin_config.models import SystemConfig
    from app.compliance.purpose_models import ProcessingPurpose
    from app.config.settings import get_settings as _get_settings
    from app.database import get_session_factory

    settings = _get_settings()

    async with get_session_factory()() as db:
        async def _cfg(key: str) -> str | None:
            row = (
                await db.execute(
                    sa_select(SystemConfig).where(SystemConfig.key == key)
                )
            ).scalar_one_or_none()
            return str(row.value) if row else None

        controller_name = await _cfg("ropa.controller_name") or "Not configured"
        controller_contact = await _cfg("ropa.controller_contact") or "Not configured"
        dpo_contact = await _cfg("ropa.dpo_contact") or "Not configured"
        legal_basis = (
            await _cfg("ropa.legal_basis")
            or "Legitimate interest / Contract performance"
        )

        if layer == "summary":
            return {
                "layer": "summary",
                "gdpr_article": "13",
                "controller": {"name": controller_name, "contact": controller_contact},
                "purposes": [
                    "Routing LLM API requests through governed gateway",
                    "DLP scanning for sensitive data protection",
                    "Usage analytics and rate limiting",
                    "Security monitoring and incident detection",
                ],
                "rights": {
                    "access": "GET /v1/admin/compliance/dsar/by-email/{email}",
                    "erasure": "POST /v1/admin/compliance/dsar/erasure/by-email/{email}",
                    "portability": "GET /v1/admin/compliance/dsar/{client_id}/portable",
                },
                "dpo_contact": dpo_contact,
                "full_notice": "GET /privacy-notice?layer=full",
            }

        if layer == "purposes":
            purpose_rows = (await db.execute(
                sa_select(ProcessingPurpose).order_by(ProcessingPurpose.created_at)
            )).scalars().all()

            purposes_detail = [
                {
                    "purpose": "LLM API Request Processing",
                    "description": "Routing enterprise LLM requests through governed gateway with DLP scanning, rate limiting, and audit logging",
                    "lawful_basis": legal_basis,
                    "data_categories": [
                        "Request metadata (timestamps, model selection, token counts)",
                        "User identifiers (email via SSO, API client ID)",
                        "DLP scan results (pattern matches, no content stored)",
                    ],
                    "retention_days": settings.audit_log_retention_days,
                },
            ]
            for p in purpose_rows:
                purposes_detail.append({
                    "purpose": p.purpose,
                    "description": p.description or p.purpose,
                    "lawful_basis": p.lawful_basis,
                    "data_categories": p.data_categories or [],
                    "retention_days": p.retention_days or settings.audit_log_retention_days,
                })

            return {
                "layer": "purposes",
                "gdpr_article": "13",
                "controller": {"name": controller_name},
                "processing_purposes": purposes_detail,
                "full_notice": "GET /privacy-notice?layer=full",
            }

    # layer == "full" (default) — return everything
    return {
        "layer": "full",
        "gdpr_article": "13",
        "controller": {"name": controller_name, "contact": controller_contact},
        "dpo_contact": dpo_contact,
        "purposes": [
            "Routing LLM API requests through governed gateway",
            "DLP scanning for sensitive data protection",
            "Usage analytics and rate limiting",
            "Security monitoring and incident detection",
        ],
        "legal_basis": legal_basis,
        "data_categories": [
            "Request metadata (timestamps, model selection, token counts)",
            "User identifiers (email via SSO, API client ID)",
            "DLP scan results (pattern matches, no content stored)",
        ],
        "data_storage": {
            "api_mode": "Prompt and response content is NOT stored — pass-through only. Only request metadata is retained.",
            "playground_mode": "Conversation content (prompts and responses) IS stored for chat history functionality. Subject to configured retention period.",
            "metadata_stored": [
                "Request metadata (timestamps, model selection, token counts)",
                "User identifiers (email via SSO, API client ID)",
                "DLP scan results (pattern matches, no content stored)",
            ],
        },
        "retention_period": f"{settings.audit_log_retention_days} days",
        "rights": {
            "access": "GET /v1/admin/compliance/dsar/by-email/{email}",
            "erasure": "POST /v1/admin/compliance/dsar/erasure/by-email/{email}",
            "portability": "GET /v1/admin/compliance/dsar/{client_id}/portable",
        },
        "supervisory_authority": "ÚOOÚ (Úřad pro ochranu osobních údajů), Czech Republic",
    }


async def _check_database() -> bool:
    try:
        from app.database import get_engine
        async with asyncio.timeout(5):
            async with get_engine().connect() as conn:
                await conn.execute(text("SELECT 1"))
        return True
    except Exception as e:
        logger.error("Database health check failed: %s", e)
        return False
