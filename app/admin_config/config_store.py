"""TTL-cached configuration store with DB-first, env-fallback pattern."""

import logging
import time
from typing import Any, Callable, Coroutine

logger = logging.getLogger(__name__)


class ConfigStore:
    """
    Central config cache. Each config domain registers a loader coroutine.
    Results are cached with TTL. Per-worker instance (no cross-process sharing).
    """

    def __init__(self, ttl_seconds: int = 5):
        self._ttl = ttl_seconds
        self._cache: dict[str, tuple[Any, float]] = {}  # key -> (value, fetched_at)
        #: Posledni hodnota, kterou loader ULOZIL USPESNE. Drzi se zvlast od cache,
        #: protoze cache expiruje po TTL — a prave po expiraci je potreba vedet,
        #: co platilo, kdyz dalsi nacteni selze.
        self._last_good: dict[str, Any] = {}

    def invalidate(self, key: str) -> None:
        self._cache.pop(key, None)

    def invalidate_all(self) -> None:
        self._cache.clear()

    async def get(
        self,
        key: str,
        loader: Callable[[], Coroutine[Any, Any, Any]],
        *,
        force_refresh: bool = False,
        keep_stale_on_error: bool = False,
    ) -> Any:
        """Vrati konfiguraci z cache, nebo ji nacte loaderem.

        `keep_stale_on_error=True` je pro konfiguraci, ktera RIDI KONTROLU:
        kdyz nacteni selze, vrati se posledni uspesne nactena hodnota a zaloguje se
        CRITICAL. Jinak by chyba nacteni znamenala tiche prepnuti na vychozi hodnoty
        prostredi — tedy zeslabeni kontroly, ktere nikdo nepozna (`output_validator_mode`
        ulozeny jako `block` by se stal `warn`). Kdyz posledni dobra hodnota neexistuje,
        vyjimka se propusti: bez znamesho nastaveni se nema cim rozhodovat a
        pozadavek ma selhat, ne projit na nejslabsi variante.
        """
        now = time.monotonic()
        cached = self._cache.get(key)
        if cached and not force_refresh and (now - cached[1]) < self._ttl:
            return cached[0]
        try:
            value = await loader()
        except Exception:
            if keep_stale_on_error and key in self._last_good:
                logger.critical(
                    "CONFIG %s NELZE NACIST — pouzivam posledni znamou hodnotu, "
                    "kontrola NENI prepnuta na vychozi nastaveni",
                    key, exc_info=True,
                )
                stale = self._last_good[key]
                # Zapsat do cache, aby se pri kazdem pozadavku nezkousela mrtva DB.
                self._cache[key] = (stale, now)
                return stale
            raise
        self._cache[key] = (value, now)
        self._last_good[key] = value
        return value


_store: ConfigStore | None = None


def get_config_store() -> ConfigStore:
    global _store
    if _store is None:
        from app.config.settings import get_settings

        _store = ConfigStore(ttl_seconds=get_settings().config_cache_ttl_seconds)
    return _store
