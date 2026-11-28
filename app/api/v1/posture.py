"""Posture feedy pro agentspm — tri read-only endpointy (kontrakt v0.2, ADR-0002/0004).

`GET /posture/inventory` · `GET /posture/events` · `GET /posture/agents`

**Jeden smer.** Gateway vydava data o svem stavu; nikdy necte posture verdikt
a nikdy podle neho nic nevynucuje. Posture nalezne, zapise a zmapuje — nevynucuje.

**Autentizace.** Kontrakt predepisuje OIDC client-credentials s rozsahem
`posture-reader`. Implementovane jsou dve cesty a rozdil mezi nimi je priznany:

1. **Token OIDC** (cesta podle kontraktu): podpis se overuje proti JWKS, kontroluje
   se vydavatel, audience a pritomnost `posture-reader` v `scp` nebo `roles`.
2. **`POSTURE_READER_TOKEN`** (odchylka od kontraktu, dokumentovana): staticky
   token v prostredi, jako u `/metrics`. Existuje proto, ze attestovana cesta
   vyzaduje registraci aplikace v Entra — do te doby by feed nebyl odzkousitelny
   vubec. Je vypnuty, kdyz promenna neni nastavena, a porovnava se v konstantnim case.

Obe cesty vraci podle kontraktu: 401 s hlavickou `WWW-Authenticate` pri chybejicim
nebo neoveritelnem tokenu, 403 kdyz token plati ale rozsah chybi.
"""
import hmac
import logging
import os
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.alerting.service import fire_alert
from app.config.settings import get_settings
from app.database import get_db
from app.posture.agents import SigningUnavailableError, build_signed_list
from app.posture.canonical import canonical_json, sha256_hex, strip_timestamps
from app.posture.events import MAX_EVENTS, PROJECTION_VERSION, build_event_stream
from app.posture.inventory import build_inventory

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/posture", tags=["posture"])

POSTURE_READER_SCOPE = "posture-reader"


def _error(status_code: int, error: str, detail: str, **kwargs: Any) -> HTTPException:
    """Chybove telo podle kontraktu: `{error, detail}`, nic navic."""
    return HTTPException(
        status_code=status_code, detail={"error": error, "detail": detail}, **kwargs
    )


async def require_posture_reader(
    authorization: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    """Overi token a rozsah `posture-reader`. Fail-closed."""
    settings = get_settings()
    scheme, _, token = (authorization or "").partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token:
        raise _error(
            401, "unauthorized", "missing bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    static_token = settings.posture_reader_token
    if static_token and hmac.compare_digest(token, static_token):
        # Odchylka od kontraktu, viz docstring modulu. Loguje se, aby se v provozu
        # poznalo, ze feed jede na statickem tokenu a ne na attestovane identite.
        logger.info("posture feed: pristup statickym tokenem (ne OIDC)")
        return {"sub": "static-token", "scp": POSTURE_READER_SCOPE}

    from app.auth.sso import _get_jwks_client

    jwks_client = _get_jwks_client()
    audience = settings.posture_audience or settings.sso_audience
    if not jwks_client or not audience:
        # Bez JWKS a audience nelze podpis overit. Pustit by znamenalo verit
        # necemu, co nikdo neoveril — proto 401, ne 200.
        logger.error(
            "posture feed: JWKS nebo audience neni nastavena, token nelze overit"
        )
        raise _error(
            401, "unauthorized", "token verification is not configured",
            headers={"WWW-Authenticate": "Bearer"},
        )

    import jwt

    try:
        signing_key = jwks_client.get_signing_key_from_jwt(token)
        claims: dict[str, Any] = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            audience=audience,
            issuer=settings.sso_issuer or None,
            options={"verify_exp": True, "verify_iss": bool(settings.sso_issuer)},
        )
    except Exception as exc:
        raise _error(
            401, "unauthorized", f"token verification failed: {type(exc).__name__}",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    from app.auth.claims import claim_values

    # Scope claim path is configurable (POZ-03): Entra "scp", generic OIDC
    # "scope". Roles are accepted as scope-equivalents for app-role setups,
    # read through the same configurable roles path as the SSO layer.
    scopes = set(claim_values(claims, settings.posture_scope_claim))
    scopes.update(claim_values(claims, settings.sso_roles_claim))
    if POSTURE_READER_SCOPE not in scopes:
        raise _error(
            403, "forbidden", f"scope/role {POSTURE_READER_SCOPE!r} required"
        )
    return claims


def _etag(body: dict[str, Any]) -> str:
    """Silny validator nad OBSAHEM stranky, ne nad okamzikem cteni.

    `collected_at` se razitkuje pri kazdem requestu, takze hash celeho tela
    by se menil kazdou vteřinu a slibovane 304 by na zive instanci nikdy
    nenastalo (zmereno auditem 2026-11-28: dva GETy po 2 s nad nezmenenym
    inventarem = dva ruzne ETagy). Casove znacky jdou proto pred hashem
    pryc — stejna sada dokumentu = stejny ETag.
    """
    return '"' + sha256_hex(canonical_json(strip_timestamps(body))) + '"'


def _encode_cursor(offset: int) -> str:
    import base64

    return base64.urlsafe_b64encode(str(offset).encode()).decode().rstrip("=")


def _decode_cursor(cursor: str) -> int:
    import base64

    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        value = int(base64.urlsafe_b64decode(padded.encode()).decode())
    except Exception as exc:
        raise _error(400, "bad_request", "undecodable pagination cursor") from exc
    if value < 0:
        raise _error(400, "bad_request", "negative pagination cursor")
    return value


@router.get("/inventory", summary="Asset inventory snapshot")
async def get_posture_inventory(
    request: Request,
    cursor: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    _claims: dict[str, Any] = Depends(require_posture_reader),
) -> Response:
    settings = get_settings()
    docs = await build_inventory(
        db, namespace=settings.posture_namespace, version=settings.app_version
    )
    offset = _decode_cursor(cursor) if cursor else 0
    page = docs[offset : offset + limit]
    next_offset = offset + limit
    body = {
        "items": page,
        "next_cursor": _encode_cursor(next_offset) if next_offset < len(docs) else None,
    }
    etag = _etag(body)
    if request.headers.get("if-none-match") == etag:
        return Response(status_code=304, headers={"ETag": etag})
    return JSONResponse(content=body, headers={"ETag": etag})


_CHAIN_EPOCH_KEY = "posture.chain_epoch"
_CHAIN_INSTANCE_KEY = "posture.chain_instance"


async def _chain_instance(db: AsyncSession) -> str:
    """Stabilni nahodny identifikator TETO databaze (jednou vygenerovany).

    Posture retezec se pocita pri cteni od genesis pres radky, ktere jsou
    v DB. Samotne pocitadlo purge nerozezna „stejna DB po prorezu" od „uplne
    nova/obnovena DB" — obe mohou mit purge=0. Instance nonce to rozlisi:
    cerstva nebo obnovena DB dostane jiny nonce, takze konzument se starym
    stavem re-ankoruje, zatimco tamper (stejna DB, stejny nonce, uriznuty
    konec) se pozna. Zapis jen pri prvnim cteni; soubeh resi ON CONFLICT.
    """
    from sqlalchemy import text

    try:
        row = (await db.execute(
            text("select value from system_config where key = :k"),
            {"k": _CHAIN_INSTANCE_KEY},
        )).first()
        if row and row[0] is not None:
            return str(row[0]).strip('"')
        nonce = os.urandom(8).hex()
        await db.execute(
            text(
                "insert into system_config (key, value) "
                "values (:k, to_jsonb(cast(:v as text))) "
                "on conflict (key) do nothing"
            ),
            {"k": _CHAIN_INSTANCE_KEY, "v": nonce},
        )
        await db.commit()
        row = (await db.execute(
            text("select value from system_config where key = :k"),
            {"k": _CHAIN_INSTANCE_KEY},
        )).first()
        return str(row[0]).strip('"') if row and row[0] is not None else nonce
    except Exception:  # pragma: no cover — tabulka muze chybet pred migraci
        logger.warning("system_config nelze cist — chain instance degraduje")
        return "0"


async def _chain_epoch(db: AsyncSession, *, namespace: str) -> str:
    """Hodnota `X-Posture-Chain-Epoch` (kontrakt 0.2.0).

    Ctyri slozky, kazda meni VSECHNY record_hashe nebo identitu retezce: nonce
    teto DB (cerstva/obnovena instance), `posture_namespace` (vstupuje do URN,
    takze jeho zmena prepise tool/model/enforcement id — audit X1), verze
    projekce (zmena tvaru tela udalosti) a pocitadlo epochy (purge nejstarsich
    `audit_records`, prejmenovani/smazani MCP serveru). Konzument na zmenu
    re-ankoruje misto falesneho poplachu o manipulaci.
    """
    from sqlalchemy import text

    instance = await _chain_instance(db)
    epoch_counter = 0
    try:
        row = (await db.execute(
            text("select value from system_config where key = :k"),
            {"k": _CHAIN_EPOCH_KEY},
        )).first()
        if row and row[0] is not None:
            epoch_counter = int(str(row[0]).strip('"'))
    except Exception:  # pragma: no cover — tabulka muze chybet pred migraci
        logger.warning("system_config nelze cist — chain epoch degraduje na 0")
    return f"{instance}.{namespace}.{PROJECTION_VERSION}.{epoch_counter}"


@router.get("/events", summary="Hash-chained posture events (JSONL)")
async def get_posture_events(
    since: datetime = Query(..., description="RFC 3339 instant; events strictly after"),
    db: AsyncSession = Depends(get_db),
    _claims: dict[str, Any] = Depends(require_posture_reader),
) -> PlainTextResponse:
    settings = get_settings()
    events, truncated = await build_event_stream(
        db, namespace=settings.posture_namespace, since=since
    )
    lines = "".join(canonical_json(event) + "\n" for event in events)
    headers = {"X-Posture-Chain-Epoch": await _chain_epoch(db, namespace=settings.posture_namespace)}
    if truncated:
        headers["X-Posture-Events-Truncated"] = "true"
        # The read-time window (MAX_EVENTS) is full: newer events are NOT in the
        # feed. The header tells the consumer, but an operator should know too —
        # fire_alert is rate-limited, so a hot read path cannot spam (audit G8).
        await fire_alert(
            "posture_feed_truncated",
            {"namespace": settings.posture_namespace, "max_events": MAX_EVENTS},
        )
    return PlainTextResponse(
        content=lines, media_type="application/x-ndjson", headers=headers
    )


@router.get("/agents", summary="Signed approved-agents list (compact JWS)")
async def get_posture_agents(
    status: str = Query(..., description="Only 'approved' is exposed in v0.2"),
    db: AsyncSession = Depends(get_db),
    _claims: dict[str, Any] = Depends(require_posture_reader),
) -> PlainTextResponse:
    if status != "approved":
        raise _error(400, "bad_request", "only status=approved is exposed in v0.2")
    settings = get_settings()
    docs = await build_inventory(
        db, namespace=settings.posture_namespace, version=settings.app_version
    )
    try:
        token = await build_signed_list(
            db,
            inventory=docs,
            policy_pack_version=f"gateway-{settings.app_version}",
            signing_key_b64=settings.posture_signing_key_b64,
            kid=settings.posture_signing_kid,
        )
    except SigningUnavailableError as exc:
        # 503, ne 200 s nepodepsanym telem: verifikator je fail-closed, takze
        # nepodepsany seznam by odmitl — a vypadalo by to jako jeho chyba.
        raise _error(503, "unavailable", str(exc)) from exc
    return PlainTextResponse(content=token, media_type="application/jose")
