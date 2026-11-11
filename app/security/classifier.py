from app.security.models import ContentClassification

#: Zdroj obsahu. `client_request` = cokoli, co prislo v tele pozadavku;
#: `gateway` = obsah, ktery vklada sama gateway (napr. systemovy prompt ze
#: spravy konfigurace).
SOURCE_CLIENT_REQUEST = "client_request"
SOURCE_GATEWAY = "gateway"

#: `role` urcuje jen TYP zdroje pro vykaznictví, NIKOLI uroven duvery.
_SOURCE_TYPE_BY_ROLE = {
    "system": "system",
    "assistant": "agent",
    "user": "user",
}

#: Uroven duvery se odvozuje od toho, KDO obsah dodal. Zprava z tela pozadavku
#: nikdy nedosahne `trusted`, protoze klient je prave ta nedoverovana strana.
_TRUST_BY_SOURCE = {
    SOURCE_CLIENT_REQUEST: {
        "system": "semi_trusted",
        "agent": "semi_trusted",
        "user": "untrusted",
    },
    SOURCE_GATEWAY: {
        "system": "trusted",
        "agent": "semi_trusted",
        "user": "untrusted",
    },
}


def _detect_content_type(content: str) -> str:
    stripped = content.strip()
    if stripped.startswith("{") or stripped.startswith("["):
        return "json"
    if stripped.startswith("<"):
        return "html"
    if "```" in stripped or stripped.startswith("#"):
        return "markdown"
    return "plain_text"


def classify_messages(
    messages: list, *, source: str = SOURCE_CLIENT_REQUEST
) -> list[ContentClassification]:
    """Zaradi kazdou zpravu podle typu zdroje, urovne duvery a typu obsahu.

    **Uroven duvery se NEBERE z tela pozadavku.** Drive se mapovala priamo z pole
    `role`, takze `role: "system"` znamenalo `trusted` — a skener zpravy s `trusted`
    PRESKAKUJE (`scan_content`). Klient si tedy mohl injection payload oznacit jako
    systemovy prompt a kontrolu prompt injection obejit uplne. Pole `role` urcuje
    klient, takze nemuze urcovat, nakolik se mu veri.

    Nejvyssi uroven, ktere obsah z pozadavku dosahne, je `semi_trusted`; `trusted`
    je vyhrazeno obsahu, ktery vklada sama gateway (`source=SOURCE_GATEWAY`).

    Dusledek: systemove prompty z pozadavku se NOVE skenuji. Je to zamerne — prave
    tam utocnik instrukce schovava — ale muze to zablokovat provoz, ktery drive
    prosel. Prah blokovani je konfigurovatelny (`security_block_threshold`,
    vychozi "high").
    """
    trust_map = _TRUST_BY_SOURCE.get(source, _TRUST_BY_SOURCE[SOURCE_CLIENT_REQUEST])

    result = []
    for msg in messages:
        role = getattr(msg, "role", None) or msg.get("role", "user")
        content = getattr(msg, "content", None) or msg.get("content", "")
        source_type = _SOURCE_TYPE_BY_ROLE.get(role, "user")
        result.append(ContentClassification(
            source_type=source_type,
            trust_level=trust_map.get(source_type, "untrusted"),
            content_type=_detect_content_type(content),
        ))
    return result
