import hashlib
import logging
from collections import OrderedDict

from app.adapters.anthropic_adapter import AnthropicAdapter
from app.adapters.azure_openai_adapter import AzureOpenAIAdapter
from app.adapters.base import ProviderAdapter
from app.adapters.ollama_adapter import OllamaAdapter
from app.adapters.openai_adapter import OpenAIAdapter
from app.config.settings import get_settings

_adapters: dict[str, ProviderAdapter] | None = None


def get_adapter_registry() -> dict[str, ProviderAdapter]:
    global _adapters
    if _adapters is None:
        settings = get_settings()
        _adapters = {}
        if settings.openai_api_key:
            _adapters["openai"] = OpenAIAdapter(
                api_key=settings.openai_api_key,
                timeout=settings.provider_timeout_seconds,
            )
        if settings.anthropic_api_key:
            _adapters["anthropic"] = AnthropicAdapter(
                api_key=settings.anthropic_api_key,
                timeout=settings.provider_timeout_seconds,
            )
        if settings.azure_openai_endpoint and settings.azure_openai_client_id:
            _adapters["azure-openai"] = AzureOpenAIAdapter(
                endpoint=settings.azure_openai_endpoint,
                tenant_id=settings.azure_openai_tenant_id or "",
                client_id=settings.azure_openai_client_id,
                client_secret=settings.azure_openai_client_secret or "",
                timeout=settings.provider_timeout_seconds,
            )
        # Ollama is always registered — availability is checked at inference time
        _adapters["ollama-local"] = OllamaAdapter(
            base_url=settings.ollama_base_url,
            timeout=settings.provider_timeout_seconds,
        )
    return _adapters


def get_adapter(provider: str) -> ProviderAdapter:
    registry = get_adapter_registry()
    adapter = registry.get(provider)
    if adapter is None:
        from app.exceptions import ProviderUnavailableError
        raise ProviderUnavailableError(provider)
    return adapter


# ---------------------------------------------------------------------------
# Credentials per klient
# ---------------------------------------------------------------------------
#
# Registr vyse drzi JEDEN adapter na providera se spolecnym klicem ze prostredi.
# Kdyz ma klient vlastni credential, potrebuje vlastni adapter — ale stavet ho
# na kazdy pozadavek by znamenalo novy HTTP klient (a novy pool spojeni) pokazde.
# Proto mala kes podle otisku tajemstvi.
#
# Kes je omezena a pri prekroceni vyhazuje nejdele nepouzity adapter, VCETNE
# pokusu ho zavrit: nezavreny async HTTP klient drzi spojeni a file deskriptory.

logger = logging.getLogger(__name__)

_MAX_CLIENT_ADAPTERS = 64
_client_adapters: "OrderedDict[str, ProviderAdapter]" = OrderedDict()


def _fingerprint(provider: str, secret: str) -> str:
    return f"{provider}:{hashlib.sha256(secret.encode('utf-8')).hexdigest()[:16]}"


def _build_with_secret(provider: str, secret: str) -> ProviderAdapter | None:
    settings = get_settings()
    if provider == "openai":
        return OpenAIAdapter(api_key=secret, timeout=settings.provider_timeout_seconds)
    if provider == "anthropic":
        return AnthropicAdapter(api_key=secret, timeout=settings.provider_timeout_seconds)
    if provider == "azure-openai":
        # U Azure je per-client tajemstvim client secret; endpoint, tenant a
        # client id zustavaji spolecne — nejsou to tajemstvi.
        if not (settings.azure_openai_endpoint and settings.azure_openai_client_id):
            return None
        return AzureOpenAIAdapter(
            endpoint=settings.azure_openai_endpoint,
            tenant_id=settings.azure_openai_tenant_id or "",
            client_id=settings.azure_openai_client_id,
            client_secret=secret,
            timeout=settings.provider_timeout_seconds,
        )
    # Ollama bezi lokalne bez autentizace — neni co delit per klient.
    return None


async def _close_quietly(adapter: object) -> None:
    for name in ("aclose", "close"):
        closer = getattr(adapter, name, None)
        if closer is None:
            continue
        try:
            result = closer()
            if hasattr(result, "__await__"):
                await result
        except Exception:
            logger.warning("Could not close evicted adapter", exc_info=True)
        return


async def get_adapter_for(provider: str, secret: str | None) -> ProviderAdapter:
    """Adapter pro providera, s klientskym tajemstvim kdyz existuje.

    Bez tajemstvi se vraci spolecny adapter — to je zamerne vychozi stav, aby
    prechod na per-client credentials nerozbil existujici klienty.
    """
    if not secret:
        return get_adapter(provider)

    key = _fingerprint(provider, secret)
    cached = _client_adapters.get(key)
    if cached is not None:
        _client_adapters.move_to_end(key)
        return cached

    adapter = _build_with_secret(provider, secret)
    if adapter is None:
        # Provider nepodporuje per-client tajemstvi (nebo mu chybi spolecna
        # konfigurace). Spolecny adapter je spravna odpoved, ne chyba.
        return get_adapter(provider)

    _client_adapters[key] = adapter
    while len(_client_adapters) > _MAX_CLIENT_ADAPTERS:
        _evicted_key, evicted = _client_adapters.popitem(last=False)
        logger.info("Evicting cached per-client adapter", extra={"count": len(_client_adapters)})
        await _close_quietly(evicted)
    return adapter


def reset_client_adapter_cache() -> None:
    """Zapomene kesovane adaptery. Pro testy a po rotaci credentials."""
    _client_adapters.clear()
