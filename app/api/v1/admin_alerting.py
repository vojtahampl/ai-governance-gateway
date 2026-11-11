"""Alerting configuration admin endpoints — SIEM/SOC webhook for security events."""

import logging
import uuid

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.config_store import get_config_store
from app.admin_config.models import ConfigChangeLog, SystemConfig
from app.alerting.service import fire_alert, fire_test_alert
from app.auth.sso import SSOUser, require_role
from app.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/alerting", tags=["admin-alerting"])


def _validate_webhook_target(url: str | None) -> None:
    """Odmitne webhook, ktery miri do privatniho rozsahu.

    Kontrola bezi i pri odesilani (DNS se muze zmenit), ale ohlasit chybu uz
    pri konfiguraci je uzitecnejsi: jinak se admin dozvi az z logu, ze se jeho
    alerty nikam neposilaji.
    """
    if not url:
        return
    from app.config.settings import get_settings
    from app.security.ssrf import SSRFValidationError, validate_url_format

    if get_settings().alerting_allow_private_webhook:
        return
    try:
        validate_url_format(url)
    except SSRFValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail={"error": {"code": "invalid_webhook_url", "message": str(exc)}},
        ) from exc


VALID_EVENT_TYPES = [
    "dlp_block_secrets", "dlp_block_financial", "dlp_block_any",
    "security_block", "output_block", "approval_created",
    "auth_failure", "rate_limit_exhaustion", "config_change",
]


class UpdateAlertingConfigRequest(BaseModel):
    webhook_url: str | None = Field(default=None, max_length=500)
    enabled_events: list[str] | None = None
    webhook_urls: dict[str, str] | None = None  # per-event URLs
    format: str | None = Field(default=None, pattern="^(json|cef)$")
    auth_header: str | None = Field(default=None, max_length=500)
    reason: str | None = Field(default=None, max_length=500)


class TestAlertRequest(BaseModel):
    event_type: str | None = Field(default=None)


def _mask_url(url: str | None) -> str | None:
    if not url:
        return None
    if len(url) > 20:
        return url[:15] + "..." + url[-5:]
    return "***"


def _mask_webhook_urls(urls: dict | str | None) -> dict | None:
    if not urls or not isinstance(urls, dict):
        return None
    return {k: _mask_url(v) for k, v in urls.items()}


def _mask_auth_header(header: str | None) -> str | None:
    """Mask auth header value — show only first 6 chars + '...' to confirm it's set."""
    if not header:
        return None
    if len(header) > 6:
        return header[:6] + "..."
    return "***"


@router.get("/config")
async def get_alerting_config(
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    url_row = await db.execute(select(SystemConfig).where(SystemConfig.key == "alerting.webhook_url"))
    events_row = await db.execute(select(SystemConfig).where(SystemConfig.key == "alerting.enabled_events"))
    urls_row = await db.execute(select(SystemConfig).where(SystemConfig.key == "alerting.webhook_urls"))
    format_row = await db.execute(select(SystemConfig).where(SystemConfig.key == "alerting.format"))
    auth_header_row = await db.execute(select(SystemConfig).where(SystemConfig.key == "alerting.auth_header"))
    url = url_row.scalar_one_or_none()
    events = events_row.scalar_one_or_none()
    urls = urls_row.scalar_one_or_none()
    fmt = format_row.scalar_one_or_none()
    auth_hdr = auth_header_row.scalar_one_or_none()

    # SystemConfig.value is JSONB — scalar configs are stored as bare JSON strings.
    def _str_val(cfg: SystemConfig | None) -> str | None:
        v = cfg.value if cfg else None
        return str(v) if v is not None else None

    return {
        "config": {
            "webhook_url": _mask_url(_str_val(url)),
            "webhook_configured": bool(url and url.value),
            "enabled_events": events.value if events else VALID_EVENT_TYPES[:3],
            "available_events": VALID_EVENT_TYPES,
            "webhook_urls": _mask_webhook_urls(urls.value if urls else None),
            "format": fmt.value if fmt else "json",
            "auth_header": _mask_auth_header(_str_val(auth_hdr)),
            "auth_header_configured": bool(auth_hdr and auth_hdr.value),
        }
    }


@router.put("/config")
async def update_alerting_config(
    body: UpdateAlertingConfigRequest,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    store = get_config_store()
    changes: dict[str, object] = {}

    _validate_webhook_target(body.webhook_url)
    for _event, _url in (body.webhook_urls or {}).items():
        _validate_webhook_target(_url)

    if body.webhook_url is not None:
        from app.api.v1.admin_security_config import _upsert_config
        await _upsert_config(db, "alerting.webhook_url", body.webhook_url or None, operator.email)
        changes["webhook_url"] = {"new": _mask_url(body.webhook_url)}
        store.invalidate("alerting_config")

    if body.enabled_events is not None:
        from app.api.v1.admin_security_config import _upsert_config
        await _upsert_config(db, "alerting.enabled_events", body.enabled_events, operator.email)
        changes["enabled_events"] = {"new": body.enabled_events}
        store.invalidate("alerting_config")

    if body.webhook_urls is not None:
        from app.api.v1.admin_security_config import _upsert_config
        await _upsert_config(db, "alerting.webhook_urls", body.webhook_urls, operator.email)
        changes["webhook_urls"] = {"new": _mask_webhook_urls(body.webhook_urls)}
        store.invalidate("alerting_config")

    if body.format is not None:
        from app.api.v1.admin_security_config import _upsert_config
        await _upsert_config(db, "alerting.format", body.format, operator.email)
        changes["format"] = {"new": body.format}
        store.invalidate("alerting_config")

    if body.auth_header is not None:
        from app.api.v1.admin_security_config import _upsert_config
        from app.crypto import EncryptionUnavailableError, encrypt_value
        try:
            encrypted = encrypt_value(body.auth_header) if body.auth_header else None
        except EncryptionUnavailableError as exc:
            # T7: drive se tahle hodnota pri chybejicim klici ulozila jako PLAINTEXT.
            # Auth hlavicka webhooku je credential do SIEM — odmitnout zapis je
            # jediny pristupny zpusob, jak to neuchovat citelne.
            raise HTTPException(
                status_code=503,
                detail={
                    "error": {
                        "code": "encryption_unavailable",
                        "message": (
                            "CONFIG_ENCRYPTION_KEY is not configured, so the webhook "
                            "credential cannot be stored encrypted. Set the key and retry."
                        ),
                    }
                },
            ) from exc
        await _upsert_config(db, "alerting.auth_header", encrypted, operator.email)
        changes["auth_header"] = {"new": _mask_auth_header(body.auth_header) if body.auth_header else None}
        store.invalidate("alerting_config")

    if changes:
        db.add(ConfigChangeLog(
            entity_type="alerting_config",
            entity_id=uuid.UUID("00000000-0000-0000-0000-000000000002"),
            action="update",
            admin_user_id=operator.email,
            changes=changes,
            reason=body.reason,
        ))
        await db.commit()
        await fire_alert("config_change", {"entity_type": "alerting_config", "admin_user": operator.email})

    return await get_alerting_config(operator=operator, db=db)


@router.post("/test")
async def test_alert(
    body: TestAlertRequest | None = None,
    operator: SSOUser = Depends(require_role("gateway_admin")),
):
    event_type = (body.event_type if body else None) or "test"
    result = await fire_test_alert(event_type=event_type)
    return {"result": result}
