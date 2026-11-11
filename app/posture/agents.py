"""Podepsany seznam schvalenych agentu (compact JWS, ES256).

Seznam obsahuje **vyhradne REGISTROVANA** URN (tabulka `agent_registrations`,
vazba `client_id x agent_urn`). Deklarace z hlavicky `X-Agent-Id` se sem
NEDOSTANE: hlavicka je na ceste s API klicem ovlivnitelna volajicim, takze
samotna nikdy nedava `attested` (ADR-0004, bod 3). Kdyz neni registrovano nic,
je seznam prazdny — a to je pravdive tvrzeni („gateway neattestuje zadneho
agenta"), kdezto doplnit do nej deklarace by bylo odvozeni vydavane za mereni.

Dve veci, ktere kontrakt vyzaduje a snadno se opomenou:

* **`iat` musi byt monotonni per podepisovaci klic.** Verifikator odmitne seznam,
  jehoz `iat` klesne pod posledni prijaty (RR-05) — jinak by se dal podstrcit
  starsi stav. Posledni vydany `iat` se proto uklada do `system_config`, aby
  prezil restart procesu.
* **`exp - iat` nejvys 26 h.** Drzim 24 h, aby zbyla rezerva na posun hodin.
"""
import base64
import logging
import time
from typing import Any

import jwt
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.posture.canonical import content_hash

logger = logging.getLogger(__name__)

#: Klic, pod kterym se drzi posledni vydany `iat` (monotonie pres restarty).
_LAST_IAT_KEY = "posture.agents_last_iat"

#: 24 h; kontrakt dovoluje nejvys 26 h.
LIST_LIFETIME_SECONDS = 24 * 3600


class SigningUnavailableError(RuntimeError):
    """Neni podepisovaci klic, takze seznam nelze vydat.

    Zamerne vyjimka, nikoli nepodepsany seznam: nepodepsany seznam by verifikator
    stejne odmitl, ale az u sebe — a vypadalo by to jako jeho chyba.
    """


async def _next_iat(db: AsyncSession) -> int:
    """Monotonni `iat`, ktery NIKDY neukazuje do budoucnosti.

    Monotonie podle kontraktu znamena „nesmi klesnout pod posledni prijaty" —
    **shodna hodnota je v poradu**, regrese ne. Prvni verze tohohle kodu posouvala
    `iat` na `last + 1`, takze dva seznamy vydane v jedne sekunde dostaly cas
    o sekundu dopredu. Standardni verifikator (PyJWT s `verify_iat`) takovy token
    odmitne jako „not yet valid" a agentspm ma vlastni kontrolu `iat > now + 120 s`.
    Mereno testem, ktery na tom spadl.

    Kdyz se hodiny vrati ZPET pod posledni vydany instant, seznam se nevyda vubec:
    gateway, ktera nevi, kolik je hodin, nemuze vydat tvrzeni „stav k okamziku X".
    """
    row = (await db.execute(
        text("select value from system_config where key = :k"), {"k": _LAST_IAT_KEY}
    )).first()
    last = 0
    if row and row[0] is not None:
        try:
            last = int(str(row[0]).strip('"'))
        except (TypeError, ValueError):
            last = 0

    candidate = int(time.time())
    if candidate < last:
        raise SigningUnavailableError(
            f"hodiny se vratily zpet: posledni vydany iat je {last}, nyni {candidate}. "
            "Seznam by verifikator odmitl jako vydany v budoucnosti."
        )
    if candidate == last:
        return last  # shodny instant neni regrese; obsah je stejny tak jako tak

    await db.execute(
        text(
            "insert into system_config (key, value) "
            "values (:k, to_jsonb(cast(:v as text))) "
            "on conflict (key) do update set value = to_jsonb(cast(:v as text))"
        ),
        {"k": _LAST_IAT_KEY, "v": str(candidate)},
    )
    await db.commit()
    return candidate


async def build_signed_list(
    db: AsyncSession,
    *,
    inventory: list[dict[str, Any]],
    policy_pack_version: str,
    signing_key_b64: str | None,
    kid: str | None,
) -> str:
    """Vrati compact JWS. `agents` obsahuje POUZE attestovane URN agentu."""
    if not signing_key_b64 or not kid:
        raise SigningUnavailableError(
            "POSTURE_SIGNING_KEY_B64 nebo POSTURE_SIGNING_KID neni nastaveny"
        )
    try:
        signing_key_pem = base64.b64decode(signing_key_b64).decode("utf-8")
    except Exception as exc:
        raise SigningUnavailableError(f"podepisovaci klic nelze dekodovat: {exc}") from exc

    iat = await _next_iat(db)
    snapshot = content_hash(sorted(inventory, key=lambda doc: str(doc["id"])))
    payload = {
        "iat": iat,
        "exp": iat + LIST_LIFETIME_SECONDS,
        # Scan id je deterministicky odvozeny od obsahu snimku: dva shodne snimky
        # dostanou tentyz identifikator, takze se pozna "nic se nezmenilo".
        "scan_id": f"gw-{snapshot[:32]}",
        "policy_pack_version": policy_pack_version,
        "graph_snapshot_hash": snapshot,
        # Jen registrovana URN. NIKDY deklarace z hlavicky.
        "agents": await _registered_agents(db),
    }
    return jwt.encode(payload, signing_key_pem, algorithm="ES256", headers={"kid": kid})


async def _registered_agents(db: AsyncSession) -> list[str]:
    """Registrovana URN agentu, setridena (kontrakt ocekava pole retezcu).

    Nedosazitelna tabulka vraci PRAZDNO, ne vyjimku: prazdny seznam je pravdive
    "gateway neattestuje nic", kdezto spadnuty endpoint by vypadal jako porucha
    feedu. Rozdil je videt v logu.
    """
    try:
        rows = (await db.execute(
            text("select distinct agent_urn from agent_registrations order by agent_urn")
        )).all()
    except Exception:
        logger.warning(
            "agent_registrations nelze cist — podepsany seznam bude prazdny", exc_info=True
        )
        return []
    return [str(row[0]) for row in rows]
