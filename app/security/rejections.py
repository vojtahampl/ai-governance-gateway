"""Pocitani opakovanych odmitnuti.

Odmitnuti se dosud zaznamenavala jednotlive (audit, log, pripadne alert na
konkretni udalost), ale **nikdo je nekoreloval**. Dvacet odmitnutych pozadavku za
pet minut od jednoho subjektu neni dvacet nezavislych udalosti — je to jeden
pokus, a ten se v jednotlivych zaznamech ztraci.

Pocita se v Redisu v petiminutovem okne, aby to nestalo dotaz do DB na kazde
odmitnuti. Okno je klouzave jen priblizne (TTL od prvniho inkrementu), coz pro
prahove pravidlo staci — presne pocitani by vyzadovalo sorted set a tahle
kontrola nema byt drazsi nez to, co hlida.

Neidentifikovany pozadavek (selhala autentizace, takze neni klient) se pocita pod
`unauthenticated`. Je to hruba agregace: nerozlisi deset utocniku od jednoho.
Rozlisovat podle IP by vyzadovalo duveryhodne zpracovani `X-Forwarded-For`, ktere
je dnes jen v perimetru — proto je to zamerne priznane omezeni, ne skryte.
"""
import logging

logger = logging.getLogger(__name__)

WINDOW_SECONDS = 300
SUBJECT_UNAUTHENTICATED = "unauthenticated"

#: Stavy, ktere se pocitaji jako odmitnuti. Zamerne vycet, ne "vse krome uspechu":
#: chyba provideru neni odmitnuti a nema vest k alertu o zneuzivani.
REJECTION_STATUSES = frozenset({
    "auth_failure",       # neplatny API klic
    "forbidden",          # platny klic, nedostatecne opravneni
    "rate_limited",
    "invalid_request",    # davka nevalidnich pozadavku je signal, ne nahoda
    "security_block",     # prompt injection
    "dlp_block",
    "dlp_block_stream",
    "containment_block",
    "output_blocked",
    # `provider_unavailable` ZAMERNE NENI: porucha u provideru neni odmitnuti
    # klienta a nema vest k alertu o zneuzivani.
})


def _key(subject: str) -> str:
    return f"rejections:{subject}"


async def record(subject: str | None, kind: str) -> None:
    """Zaznamena odmitnuti. Nikdy nevyhodi vyjimku — nesmi rozbit cestu chyby."""
    target = subject or SUBJECT_UNAUTHENTICATED
    try:
        from app.rate_limiter.service import get_redis

        redis = get_redis()
        count = await redis.incrby(_key(target), 1)
        if count == 1:
            await redis.expire(_key(target), WINDOW_SECONDS)
        await redis.incrby(f"{_key(target)}:{kind}", 1)
        await redis.expire(f"{_key(target)}:{kind}", WINDOW_SECONDS)
    except Exception as exc:
        # Pocitadlo je pomocne; jeho selhani nesmi zmenit odpoved klientovi.
        # Ale tise to byt nema, jinak by chybejici detekce vypadala jako "nic se nedeje".
        logger.warning("Could not record rejection for %s (%s): %s", target, kind, exc)


async def count(subject: str) -> int | None:
    """Pocet odmitnuti v okne, nebo None, kdyz to nelze zmerit."""
    try:
        from app.rate_limiter.service import get_redis

        raw = await get_redis().get(_key(subject))
        return int(raw) if raw else 0
    except Exception as exc:
        logger.warning("Could not read rejection count for %s: %s", subject, exc)
        return None
