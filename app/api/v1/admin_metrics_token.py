"""Sprava tokenu telemetrie — rotace bez recreate kontejneru.

Token byl env-only a zachyceny pri startu aplikace, takze jedina cesta k rotaci
byla recreate — tedy nedostupnost sluzby. Tenhle endpoint umi zavest novy token
driv, nez dobihajici prestane platit, takze scrapovani se nepreрusi.
"""
import logging

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.config_store import get_config_store
from app.auth.sso import SSOUser, require_role
from app.database import get_db
from app.observability import metrics_token_store as store

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/metrics-token", tags=["admin-metrics-token"])


class RotateRequest(BaseModel):
    grace_hours: int = Field(
        default=store.DEFAULT_GRACE_HOURS, ge=0, le=720,
        description="Jak dlouho zustanou platne dosavadni tokeny. 0 = okamzite neplatne.",
    )
    label: str | None = Field(default=None, max_length=100)


@router.get("")
async def list_tokens(
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    """Metadata tokenu. **Nikdy nevraci token ani jeho hash** — jen otisk a platnosti."""
    return {"tokens": await store.describe(db)}


@router.post("/rotate")
async def rotate_token(
    body: RotateRequest,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Vyrobi novy token a dosavadnim nastavi dobeh.

    **Token se vraci jen tady a jen jednou** — v databazi je pouze jeho hash,
    takze ho nejde znovu precist. Kdyz se ztrati, provede se dalsi rotace.
    """
    token = await store.rotate(
        db, actor=operator.email, grace_hours=body.grace_hours, label=body.label,
    )
    await db.commit()
    # Cache musi jit pryc hned, jinak by novy token do 5 s neplatil.
    get_config_store().invalidate("metrics_tokens")

    from app.alerting.service import fire_alert

    await fire_alert("metrics_token_rotated", {
        "by": operator.email, "grace_hours": body.grace_hours,
    })

    return {
        "token": token,
        "grace_hours": body.grace_hours,
        "note": "Token se zobrazuje pouze nyni; v databazi je jen jeho hash.",
    }


@router.post("/revoke-all")
async def revoke_all_tokens(
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Okamzite zneplatni vsechny tokeny z databaze.

    Env token (`METRICS_TOKEN`) tim neprestane platit — je to zalozni cesta pro
    pripad, ze by se databaze stala necitelnou. Odvolani env tokenu vyzaduje
    zmenu prostredi a restart.
    """
    removed = await store.revoke_all(db, actor=operator.email)
    await db.commit()
    get_config_store().invalidate("metrics_tokens")

    from app.alerting.service import fire_alert

    await fire_alert("metrics_tokens_revoked", {"by": operator.email, "removed": removed})
    return {
        "removed": removed,
        "note": "METRICS_TOKEN z prostredi zustava platny; jeho odvolani vyzaduje restart.",
    }
