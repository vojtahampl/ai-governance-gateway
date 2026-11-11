"""Fail-closed authentication guard for the metrics endpoint.

Mitigation M13 for threat T18 (telemetry path published outside the identity proxy
with an *optional* token check). The defect this module replaces is the conditional
``if metrics_token:`` in ``app/observability/metrics.py:92`` at baseline: with no token
configured, no authentication happened at all and telemetry was served to anyone.

Design rules enforced here:

* **Default deny.** A request is served only when the guard returns the explicit
  :data:`ALLOW` marker. Any other value -- including ``None``, an empty string or an
  unrecognised object -- is treated as a denial by :func:`metrics_response`. An implicit
  ``return`` in Python yields ``None``, so ``None`` must never mean "allowed": that would
  reproduce, in the fix, the very fail-open pattern being fixed.
* **Byte comparison.** The presented and expected tokens are compared as UTF-8 bytes.
  Comparing ``str`` values turns a non-ASCII header into a ``TypeError`` from
  ``hmac.compare_digest``, which the application converts into a 500 -- an unauthenticated
  request must end in a denial, not in a server error.
* **Reason codes stay internal.** The outward response body is identical for every denial
  reason, so the endpoint does not reveal whether the check is configured at all.
* **No per-request logging.** The guard is a pure function on a publicly reachable path;
  it does not log, and every path returns a verdict instead of raising. The one-off
  warning about a missing token is emitted at
  application start-up by ``setup_metrics``, never per request, and never with the value.

Standard library only (``hmac``): the module must stay importable without ``fastapi``,
without ``prometheus_client`` and without instantiating application settings, so that the
guard can be tested without constructing the whole application.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Callable, Final, Iterable


class _AllowMarker:
    """Type of the single :data:`ALLOW` marker. Deliberately not a ``str``."""

    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return "ALLOW"


#: The only value that means "serve the telemetry". Compared by identity (``is ALLOW``).
ALLOW: Final[_AllowMarker] = _AllowMarker()

#: Internal denial reason codes. They never reach the response body.
TOKEN_NOT_CONFIGURED: Final[str] = "token_not_configured"
MISSING_BEARER: Final[str] = "missing_bearer"
TOKEN_MISMATCH: Final[str] = "token_mismatch"

#: Response body used for every denial, byte-identical to the baseline denial body.
UNAUTHORIZED_BODY: Final[str] = "Unauthorized"

_BEARER_PREFIX: Final[str] = "Bearer "


def is_token_configured(metrics_token: object) -> bool:
    """Return True only for a non-empty, non-whitespace string token.

    ``None`` (the configuration default), an empty string, a whitespace-only string and
    any non-string value all count as *not configured* -- fail-closed has no configuration
    back door. At baseline both ``None`` and ``""`` were falsy and therefore served
    telemetry to everyone, while ``"   "`` was truthy and silently became the expected
    token value.
    """
    return isinstance(metrics_token, str) and bool(metrics_token.strip())


def metrics_auth_denial(
    auth_header: str | None,
    metrics_token: str | None,
) -> _AllowMarker | str:
    """Decide whether a telemetry request may be served.

    Returns :data:`ALLOW` -- and nothing else -- when the request is authorised. Every
    other outcome is a non-empty internal reason code string. There is exactly one
    ``return ALLOW`` statement in this function and it sits behind a successful
    ``hmac.compare_digest`` over bytes; every other path, including the final
    fall-through, returns a reason code. Timing was not measured in this run, so no
    claim is made about it here.
    """
    if not is_token_configured(metrics_token):
        return TOKEN_NOT_CONFIGURED

    if not isinstance(auth_header, str) or not auth_header.startswith(_BEARER_PREFIX):
        # Case-sensitive scheme check: "bearer ", "Basic ..." and a bare token are denials.
        return MISSING_BEARER

    presented = auth_header[len(_BEARER_PREFIX) :]
    try:
        presented_bytes = presented.encode("utf-8")
        expected_bytes = str(metrics_token).encode("utf-8")
    except UnicodeError:
        # Unencodable header value: deny, never turn it into a server error.
        return TOKEN_MISMATCH

    if hmac.compare_digest(presented_bytes, expected_bytes):
        return ALLOW

    return TOKEN_MISMATCH


class _Unset:
    """Typ sentinelu pro „verdikt nebyl predan". Zamerne neni ``None``."""

    __slots__ = ()


#: Sentinel. Vyslovne predane ``verdict=None`` musi znamenat ODMITNUTI (guard
#: propadl), ne „spocitej si verdikt sam" — jinak by se do opravy vratil presne
#: ten fail-open vzor, ktery tenhle modul odstranuje.
_UNSET: Final[_Unset] = _Unset()


def metrics_response(
    auth_header: str | None,
    metrics_token: str | None,
    *,
    render: Callable[[], str],
    verdict: object = _UNSET,
) -> tuple[int, str]:
    """Authorise first, render second.

    ``render`` is keyword-only and is called **only** when the guard returned
    :data:`ALLOW`. Anything else -- a reason code, ``None`` from a guard that fell through,
    or any unrecognised value -- produces ``(401, "Unauthorized")`` without touching the
    telemetry source.

    ``verdict`` umoznuje predat rozhodnuti zvenci (napr. z
    :func:`metrics_auth_denial_any` pri rotaci tokenu). Kdyz se nepreda, pocita se
    z ``metrics_token`` jako dosud.
    """
    if verdict is _UNSET:
        verdict = metrics_auth_denial(auth_header, metrics_token)
    if verdict is not ALLOW:
        return (401, UNAUTHORIZED_BODY)
    return (200, render())


# ---------------------------------------------------------------------------
# Rotace: vice soucasne platnych tokenu
# ---------------------------------------------------------------------------
#
# Puvodne byl token jediny a zachyceny pri startu, takze rotace znamenala recreate
# kontejneru — tedy nedostupnost. Platnych tokenu muze byt vic (novy + dobihajici
# stary), aby se rotace dala provest bez vypadku.
#
# Ulozene jsou jen SHA-256 hashe, nikoli tokeny: cteni databaze tim token
# neprozradi. Hashovani tu je na identifikaci, ne na odolnost proti hadani —
# token je nahodny 256bitovy retezec, takze slovnikovy utok nema co zkouset.


def hash_token(token: str) -> str:
    """SHA-256 tokenu v hex. Prazdny vstup da prazdny retezec, nikoli hash prazdna."""
    if not token:
        return ""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def metrics_auth_denial_any(
    authorization: object, expected_hashes: Iterable[str]
) -> object:
    """Jako :func:`metrics_auth_denial`, ale proti MNOZINE platnych hashu.

    Default deny plati stejne: vraci :data:`ALLOW` pouze pri shode, jinak kod duvodu.
    Prazdna mnozina znamena, ze neni co porovnavat — tedy odmitnuti, ne pruchod.
    """
    valid = {h for h in expected_hashes if h}
    if not valid:
        return TOKEN_NOT_CONFIGURED

    if not isinstance(authorization, str) or not authorization.startswith(_BEARER_PREFIX):
        return MISSING_BEARER

    presented = hash_token(authorization[len(_BEARER_PREFIX):])
    if not presented:
        return MISSING_BEARER

    for candidate in valid:
        # Porovnani v konstantnim case i tady, byt jde o hashe: nestoji to nic
        # a nevyrabi to vyjimku z pravidla, ktere plati vedle.
        if hmac.compare_digest(presented, candidate):
            return ALLOW
    return TOKEN_MISMATCH
