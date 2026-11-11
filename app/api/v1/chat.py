import asyncio
import fnmatch
import json as _json
import logging
import time
import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.base import Message as AdapterMessage
from app.adapters.base import NormalizedRequest
from app.audit.service import AuditContext, write_audit_record
from app.auth.models import Client
from app.auth.service import authenticate, extract_bearer_token
from app.config.model_registry import get_model_config, resolve_alias
from app.config.settings import get_settings
from app.database import get_db
from app.exceptions import (
    AuthenticationError,
    AuthorizationError,
    ContainmentError,
    CredentialsNotProvisionedError,
    ProviderError,
    ProviderUnavailableError,
    RateLimitError,
    ValidationError,
)
from app.rate_limiter.service import (
    TpdReservation,
    check_and_increment_rpm,
    estimate_request_tokens,
)
from app.usage.service import UsageContext, record_usage

logger = logging.getLogger(__name__)

def stream_audit_outcome(
    *, stream_failed: bool, dlp_blocked: bool, dlp_detected_after_delivery: bool = False
) -> tuple[str, int]:
    """Stav a HTTP kod pro auditni zaznam streamovane odpovedi.

    Vytazeno z closure, aby to slo otestovat bez HTTP vrstvy. Puvodni kod mel jen
    dve vetve (dlp_blocked / success), takze vyjimka ve streamu propadla do
    "success" a audit tvrdil uspech u requestu, ktery selhal. HTTP kod zustava 200,
    protoze hlavicky uz odesly — rozlisujici informace je proto ve STAVU.
    """
    if stream_failed:
        return "stream_error", 200
    if dlp_blocked:
        return "dlp_block_stream", 200
    if dlp_detected_after_delivery:
        # Obsah uz byl odeslan, takze "dlp_block" by byla neprava zprava: nic se
        # nezablokovalo. Zaznam musi rikat, ze se nalez zjistil POZDE.
        return "dlp_detect_after_delivery", 200
    return "success", 200


router = APIRouter()


# --- Request/Response Models ---

#: Strop na pocet zprav v jednom pozadavku. Pole `messages` melo jen `min_length=1`,
#: takze klient mohl poslat libovolne mnoho zprav po 100 000 znacich — u realnych
#: placenych uctu je to prima penezni skoda.
MAX_MESSAGES_PER_REQUEST = 200

#: Strop na souctovou velikost promptu. Soucin stropu vyse (200 x 100 000 znaku)
#: je porad prilis velky, takze rozhoduje tenhle agregatni limit.
MAX_PROMPT_CHARS = 400_000


class MessageInput(BaseModel):
    # Same fail-loud rule as ChatRequest (C2): unknown message keys
    # (`name`, `tool_calls`, multi-part content, ...) are rejected with a
    # 422 naming the field, never silently dropped.
    model_config = {"extra": "forbid"}

    role: str = Field(
        ...,
        pattern="^(system|user|assistant)$",
        description="Role of the message author. Allowed values: `system`, `user`, `assistant`.",
        examples=["user"],
    )
    content: str = Field(
        ...,
        min_length=1,
        max_length=100_000,
        description="Text content of the message. Maximum 100 000 characters.",
        examples=["Explain what a transformer model is in one sentence."],
    )


class MetadataInput(BaseModel):
    request_id: str | None = Field(
        default=None,
        description="Your own request identifier. Echoed back in the response under `gateway.client_request_id`. Useful for correlating requests in your own logs.",
        examples=["req-abc-123"],
    )
    use_case: str | None = Field(
        default=None,
        description="Optional label recorded in the audit log for cost attribution or reporting (e.g. `customer-support`, `code-review`, `summarisation`).",
        examples=["customer-support"],
    )


class ChatRequest(BaseModel):
    # FAIL-LOUD on unsupported OpenAI fields (independent revalidation C2):
    # without extra="forbid", pydantic silently DROPPED `tools`,
    # `response_format`, `top_p`, ... — an OpenAI client sending tools got a
    # response with no tool calls and no explanation. A governance gateway
    # must reject what it will not honor, not swallow it. The supported
    # subset is documented in README ("Supported OpenAI subset") and the 422
    # from this model names the offending field. Breaking change for clients
    # that relied on silent dropping — deliberately.
    model_config = {"extra": "forbid", "json_schema_extra": {"examples": [
        {
            "model": "gpt-4o-mini",
            "messages": [
                {"role": "system", "content": "You are a helpful assistant."},
                {"role": "user", "content": "What is the capital of France?"},
            ],
            "max_tokens": 256,
            "temperature": 0.7,
            "metadata": {"request_id": "req-abc-123", "use_case": "demo"},
        }
    ]}}

    model: str = Field(
        ...,
        min_length=1,
        max_length=100,
        description="Gateway model ID to use. Call `GET /v1/models` to list models available to your API key.",
        examples=["gpt-4o-mini"],
    )
    messages: list[MessageInput] = Field(
        ...,
        min_length=1,
        max_length=MAX_MESSAGES_PER_REQUEST,
        description=(
            "Conversation history as an ordered list of messages. Must contain at least one "
            f"message and at most {MAX_MESSAGES_PER_REQUEST}. The last message should have role `user`."
        ),
    )
    max_tokens: int | None = Field(
        default=None,
        ge=1,
        le=32000,
        description="Maximum number of tokens to generate in the response. When omitted the provider default applies. Range: 1–32 000.",
        examples=[512],
    )
    temperature: float | None = Field(
        default=None,
        ge=0.0,
        le=2.0,
        description="Sampling temperature controlling response randomness. `0` is fully deterministic, `1` is the provider default, `2` is maximum creativity. When omitted the provider default applies.",
        examples=[0.7],
    )
    metadata: MetadataInput | None = Field(
        default=None,
        description="Optional metadata for audit logging and request correlation. Not sent to the AI provider.",
    )
    stream: bool = Field(
        default=False,
        description="Set to `true` for Server-Sent Events (SSE) streaming response.",
    )


class MessageOutput(BaseModel):
    role: str = Field(..., description="Always `assistant` for generated responses.")
    content: str = Field(..., description="Generated text content.")


class ChoiceOutput(BaseModel):
    index: int = Field(..., description="Zero-based index of this choice.")
    message: MessageOutput
    finish_reason: str = Field(..., description="Reason the model stopped generating. Typical values: `stop` (natural end), `length` (max_tokens reached).")


class UsageOutput(BaseModel):
    prompt_tokens: int = Field(..., description="Number of tokens in the input messages.")
    completion_tokens: int = Field(..., description="Number of tokens generated by the model.")
    total_tokens: int = Field(..., description="Total tokens consumed by this request (prompt + completion). Counts against your daily token budget.")


class GatewayMeta(BaseModel):
    request_id: str = Field(..., description="Gateway-assigned request UUID. Include this in support requests.")
    client_request_id: str | None = Field(..., description="Your `metadata.request_id` echoed back, or `null` if not provided.")
    latency_ms: int = Field(..., description="Total round-trip latency in milliseconds (gateway → provider → gateway).")
    failover_from: str | None = Field(default=None, description="Original provider/model that failed, if failover occurred.")


class ChatResponse(BaseModel):
    id: str = Field(..., description="Provider-assigned response ID.")
    model: str = Field(..., description="Model ID that was used to generate the response.")
    provider: str = Field(..., description="AI provider that handled the request (e.g. `openai`, `anthropic`).")
    choices: list[ChoiceOutput] = Field(..., description="List of generated responses. Currently always contains exactly one choice.")
    usage: UsageOutput
    gateway: GatewayMeta = Field(..., description="Gateway metadata for logging and support.")


class ErrorDetail(BaseModel):
    code: str
    message: str
    request_id: str


class ErrorResponse(BaseModel):
    error: ErrorDetail


# --- Route Handler ---

# Hlavicka, kterou se klientovi vykazuji parametry, jez poskytovatel NEPRIJAL
# (dnes `temperature` u anthropic, ktere ji v 1.x zrusilo). Telo odpovedi je
# OpenAI-kompatibilni, takze pole do nej pridat nejde; mlcet by ale znamenalo
# tvrdit, ze se parametr uplatnil.
UNSUPPORTED_PARAMS_HEADER = "X-Gateway-Unsupported-Params"


def _dlp_provider_type(provider: str) -> str:
    """Typ poskytovatele pro DLP politiku: lokalni inference vs. cloud.

    Rozdil neni kosmeticky: `_LOCAL_BLOCK` nema `SENSITIVE_NATIONAL_ID`, kdezto
    `_CLOUD_BLOCK` ho blokuje. Tentyz prompt tedy u lokalniho modelu projde s WARN
    a u cloudoveho se zablokuje. Proto se ten typ musi odvozovat od poskytovatele,
    KTEREMU SE DATA SKUTECNE POSLOU — tedy i po failoveru, ne jen od primáru.
    """
    from app.dlp.policy import PROVIDER_CLOUD, PROVIDER_LOCAL

    return PROVIDER_LOCAL if provider == "ollama-local" else PROVIDER_CLOUD


def _dlp_block_event(categories: list[str]) -> str:
    """Nazev alertovaci udalosti podle kategorii — shodne pro primár i failover.

    Zamerne se nezavadi vlastni `dlp_block_failover`: pravidla v DB jsou zalozena
    na tyhle tri udalosti, takze novy nazev by znamenal alert, ktery nikdo neodebira.
    Informace o failoveru jde do payloadu.
    """
    if "SECRETS" in categories:
        return "dlp_block_secrets"
    if "FINANCIAL" in categories:
        return "dlp_block_financial"
    return "dlp_block_any"


async def _scan_stream_dlp(content: str, provider_type: str, db):
    """DLP sken streamovane odpovedi spravovanou sadou pravidel.

    Vstup se skenoval DB-backed variantou (`scan_text_async` + `evaluate_async`),
    kdezto stream pouzival sync `scan_text` + `evaluate` nad env fallbackem. Pravidlo
    zalozene v adminu ani policy override tedy na streamovanou odpoved NEDOSAHLY —
    kontrola existovala, ale jednu z cest nekryla. Obe varianty cte ConfigStore
    s cache, takze opakovany sken ve streamu nestoji dalsi dotaz do DB.
    """
    from app.dlp.detector import scan_text_async
    from app.dlp.policy import evaluate_async

    scan = await scan_text_async(content, location="response", db=db)
    verdict = await evaluate_async([scan], provider_type=provider_type, db=db)
    return scan, verdict


async def _record_dlp_hits(findings, direction: str, provider_type: str, request_id: str) -> None:
    """Record DLP hit events to DB (fire-and-forget, never blocks pipeline)."""
    try:
        from app.admin_config.models import DlpHitEvent
        from app.database import get_session_factory

        async with get_session_factory()() as db:
            for f in findings:
                db.add(DlpHitEvent(
                    rule_name=f.pattern_name,
                    category=f.category,
                    severity=f.severity,
                    direction=direction,
                    provider_type=provider_type,
                    request_id=request_id,
                ))
            await db.commit()
    except Exception as e:
        import logging
        logging.getLogger(__name__).warning("DLP hit tracking failed (non-fatal): %s", e)


async def _evaluate_custom_alert_rules(audit_ctx: "AuditContext") -> None:
    """Evaluate custom alert rules against completed request context."""
    try:
        from app.alerting.rule_engine import evaluate_rules, load_alert_rules
        rules = await load_alert_rules()
        if not rules:
            return
        context = {
            "model_requested": audit_ctx.model_requested,
            "provider_used": audit_ctx.provider_used,
            "client_id": audit_ctx.client_id,
            "use_case": audit_ctx.use_case,
            "data_region": audit_ctx.data_region,
            "status": audit_ctx.status,
            "security_risk_level": audit_ctx.security_risk_level,
            "total_tokens": audit_ctx.total_tokens,
            "prompt_tokens": audit_ctx.prompt_tokens,
            "completion_tokens": audit_ctx.completion_tokens,
            "latency_ms": audit_ctx.latency_ms,
        }
        matched = evaluate_rules(rules, context)
        for match in matched:
            from app.alerting.service import fire_alert
            await fire_alert(match["event_type"], {
                "rule_name": match["rule_name"],
                "severity": match["severity"],
                "request_id": audit_ctx.request_id,
            })
    except Exception as e:
        logging.getLogger(__name__).warning("Custom alert rule evaluation failed: %s", e)


async def _load_security_config() -> dict:
    """Load security config from ConfigStore (DB-first, env fallback). Cached 5s."""
    from app.admin_config.config_store import get_config_store

    store = get_config_store()

    async def _loader():
        try:
            from sqlalchemy import select

            from app.admin_config.models import SystemConfig
            from app.database import get_session_factory

            config = {}
            async with get_session_factory()() as db:
                for key, field in [("security.output_validator_mode", "output_validator_mode"), ("security.block_threshold", "block_threshold")]:
                    result = await db.execute(select(SystemConfig).where(SystemConfig.key == key))
                    row = result.scalar_one_or_none()
                    if row:
                        config[field] = row.value
            return config
        except Exception:
            # T3: drive se tady vracelo `{}`, takze chyba nacteni znamenala TICHE
            # prepnuti na vychozi hodnoty prostredi. `output_validator_mode`
            # ulozeny v DB jako `block` se tim stal `warn` z env a nikdo to nepoznal:
            # vykaznictvi dal tvrdilo `block`, protoze cte DB, ne bezici stav.
            # Ted vyjimka propadne do ConfigStore, ktery vrati posledni ZNAMOU
            # konfiguraci (a zaloguje CRITICAL), nebo ji propusti dal, kdyz zadna
            # znama neni.
            logger.error("security_config se nepodarilo nacist z DB", exc_info=True)
            raise

    return await store.get("security_config", _loader, keep_stale_on_error=True)


async def _load_transparency_config() -> dict:
    """Load transparency config from ConfigStore (DB-first, default fallback). Cached 5s."""
    from app.admin_config.config_store import get_config_store

    store = get_config_store()

    async def _loader():
        try:
            from sqlalchemy import select

            from app.admin_config.models import SystemConfig
            from app.database import get_session_factory

            config: dict = {}
            async with get_session_factory()() as db:
                for key, field in [
                    ("transparency.enabled", "enabled"),
                    ("transparency.mode", "mode"),
                    # Vynuceni pro rizikove use case se v zive ceste necetlo vubec,
                    # pritom vykaznictvi ho uvadi jako poskytovanou kontrolu.
                    ("transparency.force_high_risk", "force_high_risk"),
                    ("transparency.high_risk_patterns", "high_risk_patterns"),
                ]:
                    result = await db.execute(select(SystemConfig).where(SystemConfig.key == key))
                    row = result.scalar_one_or_none()
                    if row:
                        config[field] = row.value
            return config
        except Exception:
            # Totez jako u security_config: vynucena transparentnost pro rizikove
            # use case je kontrola vykazovana k cl. 50 AI Actu. Tiche `{}` ji
            # vypinalo (`enabled: False`) a pozadavek odesel bez sdeleni.
            logger.error("transparency_config se nepodarilo nacist z DB", exc_info=True)
            raise

    return await store.get("transparency_config", _loader, keep_stale_on_error=True) or {}


def is_forced_transparency(config: dict, use_case: str | None) -> bool:
    """Ma se transparentnost vynutit pro tenhle rizikovy use case?

    Tahle logika zila jen v `app/chat/steps/transparency.py`, tedy v modulu, ktery
    nemel zadneho importera — zatimco vykaznictvi (ROPA, DPIA, AI Act cl. 50)
    uvadelo "forced transparency for admin-configured high-risk use cases" jako
    poskytovanou kontrolu. Bud to musi byt v zive ceste, nebo se to nema vykazovat.

    Vzory se zadavaji jako seznam nebo retezec oddeleny carkami a porovnavaji
    se glob vzorem.
    """
    if not config.get("force_high_risk"):
        return False
    if not use_case:
        return False

    raw = config.get("high_risk_patterns", "")
    patterns = raw if isinstance(raw, list) else [
        part.strip() for part in str(raw).split(",") if part.strip()
    ]
    if not patterns:
        return False
    return any(fnmatch.fnmatch(use_case, pattern) for pattern in patterns)


async def _resolve_adapter(provider: str, client, db):
    """Adapter pro providera s credentials TOHO klienta, kdyz je ma.

    Do opravy mel kazdy provider jediny klic ze prostredi, spolecny pro vsechny
    klienty: spotrebu neslo pripsat klientovi u provideru, odvolani jednoho
    klienta vyzadovalo rotaci pro vsechny a kompromitace jednoho znamenala
    kompromitaci pristupu vsech.
    """
    from app.adapters.credentials import CredentialError, client_secret
    from app.adapters.registry import get_adapter_for

    try:
        secret = await client_secret(db, str(client.id), provider)
    except CredentialError:
        # Necitelny credential se NEPREVADI na spolecny klic: klient by jel pod
        # cizi identitou a nikdo by to nepoznal.
        raise

    if secret is None and get_settings().provider_credentials_require_per_client:
        raise CredentialsNotProvisionedError(provider)

    return await get_adapter_for(provider, secret)


async def _load_provider_registry() -> dict[str, str]:
    """Load provider_key -> data_region mapping from DB (cached 60s via ConfigStore)."""
    from app.admin_config.config_store import get_config_store
    store = get_config_store()

    async def _loader():
        from sqlalchemy import select

        from app.admin_config.models import ProviderRegistryEntry
        from app.database import get_session_factory
        async with get_session_factory()() as db:
            result = await db.execute(select(ProviderRegistryEntry))
            rows = result.scalars().all()
            return {r.provider_key: r.data_region for r in rows}

    return await store.get("provider_registry", _loader) or {}


@router.post(
    "/chat/completions",
    response_model=ChatResponse,
    summary="Chat Completions",
    description=(
        "Send a chat completion request to the gateway. The gateway authenticates your API key, "
        "checks your model access policy, enforces rate limits, and routes the request to the "
        "appropriate AI provider (OpenAI, Anthropic, or Ollama).\n\n"
        "The request and response format is compatible with the OpenAI Chat Completions API.\n\n"
        "**Required header:** `Authorization: Bearer gw-your-api-key`\n\n"
        "**Supported roles:** `system`, `user`, `assistant`\n\n"
        "**Error codes:**\n"
        "- `401 unauthorized` — missing or invalid API key\n"
        "- `403 model_not_allowed` — model not in your policy\n"        "\n**Response headers:**\n"
        "- `X-Gateway-Unsupported-Params` — comma-separated request parameters the "
        "selected provider did not accept, and which therefore were **not applied** "
        "(e.g. `temperature` for Anthropic models, whose API no longer supports it). "
        "Absent header means every parameter you sent was passed through.\n"
        "- `429 rate_limit_exceeded` — RPM or daily token budget exhausted\n"
        "- `502 provider_error` — upstream AI provider returned an error"
    ),
    responses={
        401: {"description": "Missing or invalid API key"},
        403: {"description": "Model not allowed by your policy"},
        429: {"description": "Rate limit exceeded — check Retry-After header"},
        502: {"description": "AI provider error"},
    },
)
async def chat_completions(
    request: Request,
    body: ChatRequest,
    authorization: Annotated[str | None, Header()] = None,
    # ADR-0004: URN agenta DEKLARUJE volajici. Gateway ho nikdy neodvozuje
    # z `client_id` ani z `use_case` — odvozeni by bylo tvrzeni vydavane za mereni.
    x_agent_id: Annotated[str | None, Header()] = None,
    db: AsyncSession = Depends(get_db),
):
    start_time = time.monotonic()
    gateway_request_id = str(uuid.uuid4())
    client: Client | None = None
    audit_ctx = AuditContext(
        request_id=gateway_request_id,
        status="internal_error",
        http_status=500,
        latency_ms=0,
        model_requested=body.model,
        client_request_id=body.metadata.request_id if body.metadata else None,
        use_case=body.metadata.use_case if body.metadata else None,
    )

    # Deklarovano pred `try`, aby na nej mohly odkazovat i obsluhy vyjimek,
    # ktere nastanou jeste pred rezervaci.
    _tpd: TpdReservation | None = None

    try:
        settings = get_settings()

        # 1. Authenticate
        raw_key = extract_bearer_token(authorization)
        if not raw_key:
            raise AuthenticationError()
        client = await authenticate(raw_key, db)
        audit_ctx.client_id = str(client.id)
        audit_ctx.key_prefix = client.key_prefix

        # 1b. Deklarovane URN agenta (ADR-0004). Neplatna hlavicka je chyba
        # volajiciho, ne vec k tichemu zahozeni: kdo ji posle, posila ji spravne,
        # jinak si mysli, ze je jeho provoz oznaceny, a pritom neni.
        from app.posture.agent_identity import (
            InvalidAgentUrnError,
            is_registered,
            parse_agent_urn,
            record_declaration,
        )

        try:
            declared_agent = parse_agent_urn(x_agent_id)
        except InvalidAgentUrnError as exc:
            raise ValidationError(str(exc)) from exc
        if declared_agent:
            attested = await is_registered(
                db, client_id=client.id, agent_urn=declared_agent
            )
            await record_declaration(
                db,
                request_id=gateway_request_id,
                client_id=client.id,
                agent_urn=declared_agent,
                attested=attested,
            )

        # 2. Block admin clients from LLM requests (DECISION-001)
        if client.is_admin:
            raise AuthorizationError("Admin API keys cannot be used for LLM requests")

        # 3. Authorize — check model access (resolve aliases first)
        resolved_model = resolve_alias(body.model)
        model_config = get_model_config(resolved_model)
        if model_config is None:
            raise ValidationError(f"Unknown model: {body.model}")
        if resolved_model not in client.policy.allowed_models:
            raise AuthorizationError(f"Model '{body.model}' is not available for your account")

        # 4. Rate limit checks — pre-call (DECISION-002)
        # Containment se vyhodnocuje hned po autentizaci — drive nez se cokoli
        # posle providerovi. Mezi "odvolat jednoho klienta" a "zastavit sluzbu"
        # dosud nebyl zadny krok.
        from app.governance import containment as _containment

        _containment_state = await _containment.current_state(db)
        if _containment_state.is_active:
            _containment.check(_containment_state, str(client.id))

        await check_and_increment_rpm(str(client.id), client.policy.rate_limit_tier)
        # Rezervace, ne jen kontrola: drive se rozpocet pred volanim jen cetl a
        # inkrementoval az po odpovedi, takze soubezne pozadavky prosly kontrolou
        # nad tymtez stavem a limit prekrocily spolecne.
        _tpd = TpdReservation(
            str(client.id),
            estimate_request_tokens(body.messages, body.max_tokens),
        )
        await _tpd.reserve(client.policy.rate_limit_tier)

        _prompt_chars = sum(len(m.content) for m in body.messages)
        if _prompt_chars > MAX_PROMPT_CHARS:
            raise ValidationError(
                f"Combined prompt size {_prompt_chars} characters exceeds the limit "
                f"of {MAX_PROMPT_CHARS}"
            )

        # 4a. Security scan — prompt injection detection
        from app.security.classifier import classify_messages
        from app.security.policy import evaluate_policy
        from app.security.scanner import scan_content

        # Pre-fetch security config from ConfigStore (async, cached 5s)
        _security_config = await _load_security_config()

        classifications = classify_messages(body.messages)
        scan_result = scan_content(body.messages, classifications)
        decision = evaluate_policy(scan_result, block_threshold=_security_config.get("block_threshold", "high"))

        audit_ctx.security_risk_level = scan_result.risk_level
        audit_ctx.security_action = decision.action
        audit_ctx.security_pattern_ids = decision.blocked_pattern_ids or None

        if decision.action == "block":
            audit_ctx.status = "security_block"
            audit_ctx.http_status = 400
            audit_ctx.latency_ms = int((time.monotonic() - start_time) * 1000)
            await write_audit_record(audit_ctx, db)
            from app.alerting.service import fire_alert
            await fire_alert("security_block", {"risk_level": scan_result.risk_level, "request_id": gateway_request_id})
            raise HTTPException(
                status_code=400,
                detail={
                    "error": {
                        "code": "SECURITY_POLICY_VIOLATION",
                        "message": "Request blocked by security policy.",
                        "request_id": gateway_request_id,
                        "details": {"risk_level": scan_result.risk_level},
                    }
                },
            )

        # 4b. DLP scan — regex + any configured external detectors (PoC: pluggable
        # detector interface, app/dlp/detectors.py). A fail-closed external
        # detector that cannot produce a verdict blocks the request.
        from app.dlp.detector import ScanResult
        from app.dlp.detectors import DlpUnavailableError, scan_all
        from app.dlp.policy import DlpVerdict, evaluate_async

        provider_type = _dlp_provider_type(model_config.provider)
        prompt_text = " ".join(m.content for m in body.messages)  # scan all roles (FIND-004)
        try:
            dlp_scan = await scan_all(prompt_text, location="prompt", db=db)
            dlp_verdict = await evaluate_async([dlp_scan], provider_type=provider_type, db=db)
        except DlpUnavailableError as _dlp_exc:
            dlp_scan = ScanResult(location="prompt")  # nothing scanned; the block is the point
            dlp_verdict = DlpVerdict(
                action="BLOCK",
                categories=["DLP_UNAVAILABLE"],
                message_code="DLP_BLOCK",
                source="prompt",
                details={"reason": "external DLP detector unavailable (fail-closed)"},
            )

        # Track DLP hits (fire-and-forget, async)
        if dlp_scan.findings:
            asyncio.create_task(_record_dlp_hits(dlp_scan.findings, "input", provider_type, gateway_request_id))

        if dlp_verdict.action == "WARN":
            logger.warning(
                "DLP scan warning",
                extra={"request_id": gateway_request_id, "dlp_action": dlp_verdict.action, "dlp_categories": dlp_verdict.categories},
            )

        if dlp_verdict.action == "BLOCK":
            audit_ctx.status = "dlp_block"
            audit_ctx.http_status = 400
            audit_ctx.latency_ms = int((time.monotonic() - start_time) * 1000)
            await write_audit_record(audit_ctx, db)
            # Fire alert for DLP blocks
            from app.alerting.service import fire_alert
            _evt = _dlp_block_event(dlp_verdict.categories)
            await fire_alert(_evt, {"categories": dlp_verdict.categories, "request_id": gateway_request_id})
            raise HTTPException(
                status_code=400,
                detail={
                    "error": {
                        "code": "DLP_POLICY_VIOLATION",
                        "message": "Request blocked by data protection policy.",
                        "request_id": gateway_request_id,
                        "dlp": dlp_verdict.as_dict(),
                    }
                },
            )

        # 5. Route and call provider
        messages = [AdapterMessage(role=m.role, content=m.content) for m in body.messages]
        adapter = await _resolve_adapter(model_config.provider, client, db)

        # Load provider registry for data_region (cached via ConfigStore)
        _provider_registry = await _load_provider_registry()
        _data_region = _provider_registry.get(model_config.provider, "unknown")
        audit_ctx.data_region = _data_region

        # 5a. Streaming path
        if body.stream:
            # Pre-fetch transparency config (async, cached 5s)
            _transparency_cfg = await _load_transparency_config()
            _transparency_forced = is_forced_transparency(
                _transparency_cfg, audit_ctx.use_case
            )
            _transparency_enabled = (
                bool(_transparency_cfg.get("enabled", False)) or _transparency_forced
            )
            _transparency_mode = _transparency_cfg.get("mode", "headers")
            if _transparency_forced and not bool(_transparency_cfg.get("enabled", False)):
                _transparency_mode = "both"

            norm_request = NormalizedRequest(
                gateway_model_id=body.model,
                provider_model=model_config.provider_model,
                messages=messages,
                max_tokens=body.max_tokens,
                temperature=body.temperature,
            )

            async def _stream_sse():
                collected_content = ""
                final_usage = None
                _dlp_scan_interval = 500  # scan every 500 chars
                _last_dlp_scan_len = 0
                _dlp_blocked = False
                _stream_failed = False
                try:
                    async for chunk in adapter.stream_complete(norm_request):
                        if _dlp_blocked:
                            break

                        if chunk.delta_content:
                            collected_content += chunk.delta_content

                            # Mid-stream DLP check every _dlp_scan_interval characters
                            if len(collected_content) - _last_dlp_scan_len >= _dlp_scan_interval:
                                _last_dlp_scan_len = len(collected_content)
                                _stream_dlp_scan, _stream_dlp_verdict = await _scan_stream_dlp(
                                    collected_content, provider_type, db
                                )
                                if _stream_dlp_verdict.action == "BLOCK":
                                    logger.warning(
                                        "DLP blocked streaming response mid-stream",
                                        extra={"request_id": gateway_request_id, "categories": _stream_dlp_verdict.categories},
                                    )
                                    error_data = {"error": {"code": "DLP_STREAM_BLOCKED", "message": "Response terminated: sensitive data detected in output"}}
                                    yield f"data: {_json.dumps(error_data)}\n\n"
                                    yield "data: [DONE]\n\n"
                                    _dlp_blocked = True
                                    from app.alerting.service import fire_alert
                                    _evt = "dlp_block_secrets" if "SECRETS" in _stream_dlp_verdict.categories else "dlp_block_any"
                                    await fire_alert(_evt, {"categories": _stream_dlp_verdict.categories, "request_id": gateway_request_id, "direction": "output_stream"})
                                    break

                            data = {"id": f"gw-resp-{gateway_request_id}", "object": "chat.completion.chunk",
                                    "model": body.model, "choices": [{"index": 0, "delta": {"content": chunk.delta_content}, "finish_reason": None}]}
                            yield f"data: {_json.dumps(data)}\n\n"

                        if chunk.finish_reason:
                            data = {"id": f"gw-resp-{gateway_request_id}", "object": "chat.completion.chunk",
                                    "model": body.model, "choices": [{"index": 0, "delta": {}, "finish_reason": chunk.finish_reason}]}
                            yield f"data: {_json.dumps(data)}\n\n"
                            if chunk.usage:
                                final_usage = chunk.usage
                    if not _dlp_blocked:
                        yield "data: [DONE]\n\n"
                except Exception:
                    _stream_failed = True
                    logger.exception("Streaming error for %s", gateway_request_id)
                    yield f"data: {_json.dumps({'error': {'code': 'stream_error', 'message': 'Stream interrupted'}})}\n\n"
                    yield "data: [DONE]\n\n"

                # Zaverecny DLP sken. Mid-stream kontrola se spousti teprve po
                # _dlp_scan_interval znacich, takze konec odpovedi kratsi nez interval
                # se drive NEZKONTROLOVAL VUBEC — a u odpovedi kratsi nez interval
                # neprobehl zadny sken.
                _dlp_after_delivery = False
                if not _dlp_blocked and collected_content:
                    try:
                        _final_scan, _final_verdict = await _scan_stream_dlp(
                            collected_content, provider_type, db
                        )
                        if _final_verdict.action == "BLOCK":
                            # Obsah uz je u klienta, vzit zpet ho nelze. Musi to byt
                            # videt v auditu a musi to vyvolat alert — mlcet o doruceni
                            # citlivych dat je horsi nez pozdni nalez.
                            _dlp_after_delivery = True
                            logger.critical(
                                "DLP FINDING AFTER DELIVERY — streamed response already sent",
                                extra={
                                    "request_id": gateway_request_id,
                                    "categories": _final_verdict.categories,
                                },
                            )
                            from app.alerting.service import fire_alert as _fire
                            await _fire("dlp_detect_after_delivery", {
                                "categories": _final_verdict.categories,
                                "request_id": gateway_request_id,
                                "direction": "output_stream_final",
                            })
                        if _final_scan.findings:
                            asyncio.create_task(_record_dlp_hits(
                                _final_scan.findings, "output", provider_type, gateway_request_id
                            ))
                    except Exception:
                        logger.exception(
                            "Final DLP scan failed for %s — output went unscanned",
                            gateway_request_id,
                        )

                # Post-stream output validation (skip if DLP already blocked mid-stream)
                if not _dlp_blocked:
                    from app.security.output_validator import validate_output as _validate_output

                    output_scan = _validate_output(collected_content)
                    if output_scan.risk_level in ("high", "critical"):
                        logger.warning(
                            "Output validation flagged streamed response (post-stream, cannot block)",
                            extra={"request_id": gateway_request_id, "risk_level": output_scan.risk_level, "risk_score": output_scan.risk_score},
                        )

                # Post-stream bookkeeping
                latency_ms = int((time.monotonic() - start_time) * 1000)
                audit_ctx.status, audit_ctx.http_status = stream_audit_outcome(
                    stream_failed=_stream_failed,
                    dlp_blocked=_dlp_blocked,
                    dlp_detected_after_delivery=_dlp_after_delivery,
                )
                audit_ctx.latency_ms = latency_ms
                audit_ctx.provider_used = adapter.provider_name
                if final_usage:
                    audit_ctx.prompt_tokens = final_usage.prompt_tokens
                    audit_ctx.completion_tokens = final_usage.completion_tokens
                    audit_ctx.total_tokens = final_usage.total_tokens
                    await _tpd.settle(final_usage.total_tokens)
                else:
                    # Stream skoncil bez udaje o spotrebe (napr. selhani) — rezervaci
                    # nelze dorovnat na skutecnost, takze se vrati.
                    await _tpd.release()
                await write_audit_record(audit_ctx, db)
                # 8. Evaluate custom alert rules (fire-and-forget)
                asyncio.create_task(_evaluate_custom_alert_rules(audit_ctx))
                asyncio.create_task(record_usage(UsageContext(
                    request_id=gateway_request_id, provider=adapter.provider_name,
                    model=body.model,
                    input_tokens=audit_ctx.prompt_tokens or 0,
                    output_tokens=audit_ctx.completion_tokens or 0,
                    total_tokens=audit_ctx.total_tokens or 0,
                    # Drive tu bylo "success" natvrdo, takze selhany stream se ve
                    # vykazu spotreby jevil jako uspesny — stejna trida jako u auditu.
                    latency_ms=latency_ms, response_status=audit_ctx.status,
                    client_id=client.id,
                )))

            stream_headers: dict[str, str] = {
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            }
            if _transparency_enabled and _transparency_mode in ("headers", "both"):
                stream_headers["X-AI-Provider"] = adapter.provider_name
                stream_headers["X-AI-Model"] = body.model
                stream_headers["X-AI-Region"] = _data_region or "unknown"
            # Ve streamu se to musi vedet PRED prvnim bajtem, jinak hlavicku
            # pripojit nelze — proto dotaz na adapter, ne odecet z odpovedi.
            _unsupported = adapter.unsupported_params(norm_request)
            if _unsupported:
                stream_headers[UNSUPPORTED_PARAMS_HEADER] = ", ".join(_unsupported)

            return StreamingResponse(
                _stream_sse(),
                media_type="text/event-stream",
                headers=stream_headers,
            )

        # 5b. Non-streaming path (with failover)
        norm_request = NormalizedRequest(
            gateway_model_id=body.model,
            provider_model=model_config.provider_model,
            messages=messages,
            max_tokens=body.max_tokens,
            temperature=body.temperature,
        )
        failover_from: str | None = None
        try:
            provider_response = await adapter.complete(norm_request)
        except (ProviderError, ProviderUnavailableError) as primary_err:
            failover_id = model_config.failover_model
            failover_config = get_model_config(failover_id) if failover_id else None
            if not settings.failover_enabled or not failover_config:
                raise
            logger.warning(
                "Provider %s failed for %s — failover to %s",
                model_config.provider, body.model, failover_id,
            )
            failover_from = f"{model_config.provider}/{body.model}"
            assert failover_id is not None  # guaranteed by check above

            # T2: DLP verdikt vyse platil pro typ poskytovatele PRIMÁRU. Failover muze
            # vest na jiny typ, kde je sada blokovanych kategorii sirsi — prompt
            # s rodnym cislem u lokalniho modelu projde (WARN), u cloudoveho se blokuje.
            # Bez tohohle preohodnoceni by stacil vypadek lokalni inference k tomu, aby
            # data proslá "lokalni" politikou odtekla do cloudu, a audit by o tom
            # nerekl nic: zapsalo by se `success`.
            fo_provider_type = _dlp_provider_type(failover_config.provider)
            if fo_provider_type != provider_type:
                fo_verdict = await evaluate_async(
                    [dlp_scan], provider_type=fo_provider_type, db=db
                )
                if fo_verdict.action == "BLOCK":
                    audit_ctx.status = "dlp_block"
                    audit_ctx.http_status = 400
                    audit_ctx.provider_used = failover_config.provider
                    audit_ctx.data_region = _provider_registry.get(
                        failover_config.provider, "unknown"
                    )
                    audit_ctx.latency_ms = int((time.monotonic() - start_time) * 1000)
                    await write_audit_record(audit_ctx, db)
                    from app.alerting.service import fire_alert
                    await fire_alert(
                        _dlp_block_event(fo_verdict.categories),
                        {
                            "categories": fo_verdict.categories,
                            "request_id": gateway_request_id,
                            "failover_from": failover_from,
                            "failover_to": f"{failover_config.provider}/{failover_id}",
                        },
                    )
                    logger.warning(
                        "Failover to %s zastaven DLP politikou cile (%s) — data se neposlala",
                        failover_id, ", ".join(fo_verdict.categories),
                        extra={"request_id": gateway_request_id},
                    )
                    raise HTTPException(
                        status_code=400,
                        detail={
                            "error": {
                                "code": "DLP_POLICY_VIOLATION",
                                "message": (
                                    "Primary provider failed and the failover target is "
                                    "subject to a stricter data protection policy."
                                ),
                                "request_id": gateway_request_id,
                                "dlp": fo_verdict.as_dict(),
                            }
                        },
                    )

            try:
                fo_adapter = await _resolve_adapter(failover_config.provider, client, db)
                fo_request = NormalizedRequest(
                    gateway_model_id=failover_id,
                    provider_model=failover_config.provider_model,
                    messages=messages,
                    max_tokens=body.max_tokens,
                    temperature=body.temperature,
                )
                provider_response = await fo_adapter.complete(fo_request)
            except (ProviderError, ProviderUnavailableError):
                raise primary_err  # failover also failed — report original error

            # T9: region se nacetl pro primár (krok 5). Po failoveru data odesla
            # JINEMU poskytovateli, casto v jine jurisdikci (openai US <-> anthropic EU),
            # takze zapsany `data_region` by tvrdil misto, kde se nic nestalo.
            audit_ctx.data_region = _provider_registry.get(
                failover_config.provider, "unknown"
            )

        # 6. Post-call: increment token counter (DECISION-002)
        await _tpd.settle(provider_response.usage.total_tokens)

        # 6a. Output validation — scan provider response for leaked secrets/injection
        from app.security.output_validator import validate_output

        _output_mode = _security_config.get("output_validator_mode", settings.output_validator_mode)
        if _output_mode != "off":
            response_content = provider_response.choices[0].message.content if provider_response.choices else ""
            output_scan = validate_output(response_content)
            if output_scan.risk_level in ("high", "critical"):
                logger.warning(
                    "Output validation flagged response",
                    extra={"request_id": gateway_request_id, "risk_level": output_scan.risk_level, "risk_score": output_scan.risk_score},
                )
                if _output_mode == "block":
                    audit_ctx.status = "output_blocked"
                    audit_ctx.http_status = 502
                    audit_ctx.latency_ms = int((time.monotonic() - start_time) * 1000)
                    await write_audit_record(audit_ctx, db)
                    from app.alerting.service import fire_alert
                    await fire_alert("output_block", {"risk_level": output_scan.risk_level, "request_id": gateway_request_id})
                    raise HTTPException(
                        status_code=502,
                        detail={"error": {"code": "output_blocked", "message": "Response blocked by output security policy", "request_id": gateway_request_id}},
                    )
            elif output_scan.risk_level == "medium":
                logger.warning(
                    "Output validation flagged response (medium)",
                    extra={"request_id": gateway_request_id, "risk_level": output_scan.risk_level, "risk_score": output_scan.risk_score},
                )

        # 7. Build response
        latency_ms = int((time.monotonic() - start_time) * 1000)
        audit_ctx.status = "success"
        audit_ctx.http_status = 200
        audit_ctx.latency_ms = latency_ms
        audit_ctx.provider_used = provider_response.provider
        audit_ctx.prompt_tokens = provider_response.usage.prompt_tokens
        audit_ctx.completion_tokens = provider_response.usage.completion_tokens
        audit_ctx.total_tokens = provider_response.usage.total_tokens
        audit_ctx.provider_request_id = provider_response.provider_request_id

        await write_audit_record(audit_ctx, db)

        # 8. Evaluate custom alert rules (fire-and-forget)
        asyncio.create_task(_evaluate_custom_alert_rules(audit_ctx))

        # Record usage for dashboard (fire-and-forget — never blocks the response)
        asyncio.create_task(record_usage(UsageContext(
            request_id=gateway_request_id,
            provider=provider_response.provider,
            model=body.model,
            input_tokens=provider_response.usage.prompt_tokens,
            output_tokens=provider_response.usage.completion_tokens,
            total_tokens=provider_response.usage.total_tokens,
            latency_ms=latency_ms,
            response_status="success",
            client_id=client.id,
        )))

        chat_response = ChatResponse(
            id=f"gw-resp-{gateway_request_id}",
            model=body.model,
            provider=provider_response.provider,
            choices=[
                ChoiceOutput(
                    index=c.index,
                    message=MessageOutput(role=c.message.role, content=c.message.content),
                    finish_reason=c.finish_reason,
                )
                for c in provider_response.choices
            ],
            usage=UsageOutput(
                prompt_tokens=provider_response.usage.prompt_tokens,
                completion_tokens=provider_response.usage.completion_tokens,
                total_tokens=provider_response.usage.total_tokens,
            ),
            gateway=GatewayMeta(
                request_id=gateway_request_id,
                client_request_id=body.metadata.request_id if body.metadata else None,
                latency_ms=latency_ms,
                failover_from=failover_from,
            ),
        )

        # 9. Transparency metadata (EU AI Act compliance)
        _transparency_cfg = await _load_transparency_config()
        _transparency_forced = is_forced_transparency(_transparency_cfg, audit_ctx.use_case)
        _transparency_enabled = (
            bool(_transparency_cfg.get("enabled", False)) or _transparency_forced
        )
        _transparency_mode = _transparency_cfg.get("mode", "headers")
        if _transparency_forced and not bool(_transparency_cfg.get("enabled", False)):
            # Vynuceni musi prebit vypnuty stav, jinak by "force" nic nevynucoval.
            _transparency_mode = "both"

        # Po volani uz to rika sama odpoved — vcetne pripadu, kdy pozadavek
        # doslo na failover k jinemu poskytovateli, ktery ma jinou sadu parametru.
        _unsupported = tuple(provider_response.unsupported_params or ())

        if _transparency_enabled:
            response_data = chat_response.model_dump()
            if _transparency_mode in ("body", "both"):
                response_data["transparency"] = {
                    "provider": provider_response.provider,
                    "model": body.model,
                    "data_region": _data_region or "unknown",
                }
            resp: JSONResponse = JSONResponse(content=response_data)
            if _transparency_mode in ("headers", "both"):
                resp.headers["X-AI-Provider"] = provider_response.provider
                resp.headers["X-AI-Model"] = body.model
                resp.headers["X-AI-Region"] = _data_region or "unknown"
        elif _unsupported:
            # Hlavicku lze pripojit jen k Response objektu, ne k modelu.
            resp = JSONResponse(content=chat_response.model_dump())
        else:
            return chat_response

        if _unsupported:
            resp.headers[UNSUPPORTED_PARAMS_HEADER] = ", ".join(_unsupported)
        return resp

    except AuthenticationError as e:
        # Odmitnuty pozadavek nesmi krátit denni rozpocet.
        if _tpd:
            await _tpd.release()
        latency_ms = int((time.monotonic() - start_time) * 1000)
        audit_ctx.status = "auth_failure"
        audit_ctx.http_status = 401
        audit_ctx.latency_ms = latency_ms
        await write_audit_record(audit_ctx, db)
        from app.alerting.service import fire_alert
        await fire_alert("auth_failure", {"key_prefix": audit_ctx.key_prefix, "reason": "invalid_api_key", "request_id": gateway_request_id})
        raise HTTPException(
            status_code=401,
            detail={"error": {"code": "unauthorized", "message": e.message, "request_id": gateway_request_id}},
        )

    except CredentialsNotProvisionedError as e:
        # Odmitnuty pozadavek nesmi krátit denni rozpocet.
        if _tpd:
            await _tpd.release()
        audit_ctx.status = "credentials_missing"
        audit_ctx.http_status = 403
        audit_ctx.latency_ms = int((time.monotonic() - start_time) * 1000)
        await write_audit_record(audit_ctx, db)
        logger.error(
            "Per-client provider credentials are not provisioned",
            extra={"request_id": gateway_request_id, "result": "credentials_missing"},
        )
        return JSONResponse(
            status_code=403,
            content={"error": {
                "code": "provider_credentials_not_provisioned",
                "message": str(e),
                "request_id": gateway_request_id,
            }},
        )

    except ContainmentError as e:
        # Odmitnuty pozadavek nesmi krátit denni rozpocet.
        if _tpd:
            await _tpd.release()
        audit_ctx.status = "containment_block"
        audit_ctx.http_status = 503
        audit_ctx.latency_ms = int((time.monotonic() - start_time) * 1000)
        await write_audit_record(audit_ctx, db)
        logger.warning(
            "Request refused by containment",
            extra={"request_id": gateway_request_id, "result": "containment_block"},
        )
        return JSONResponse(
            status_code=503,
            content={"error": {
                "code": "service_contained",
                "message": str(e),
                "reason": e.reason,
                "request_id": gateway_request_id,
            }},
            headers={"Retry-After": "300"},
        )

    except AuthorizationError as e:
        # Odmitnuty pozadavek nesmi krátit denni rozpocet.
        if _tpd:
            await _tpd.release()
        latency_ms = int((time.monotonic() - start_time) * 1000)
        audit_ctx.status = "forbidden"
        audit_ctx.http_status = 403
        audit_ctx.latency_ms = latency_ms
        await write_audit_record(audit_ctx, db)
        raise HTTPException(
            status_code=403,
            detail={"error": {"code": "forbidden", "message": e.message, "request_id": gateway_request_id}},
        )

    except RateLimitError as e:
        # Odmitnuty pozadavek nesmi krátit denni rozpocet.
        if _tpd:
            await _tpd.release()
        latency_ms = int((time.monotonic() - start_time) * 1000)
        audit_ctx.status = "rate_limited"
        audit_ctx.http_status = 429
        audit_ctx.latency_ms = latency_ms
        await write_audit_record(audit_ctx, db)
        return JSONResponse(
            status_code=429,
            headers={"Retry-After": str(e.retry_after_seconds)},
            content={"error": {"code": "rate_limit_exceeded", "message": e.message, "request_id": gateway_request_id}},
        )

    except ValidationError as e:
        # Odmitnuty pozadavek nesmi krátit denni rozpocet.
        if _tpd:
            await _tpd.release()
        latency_ms = int((time.monotonic() - start_time) * 1000)
        audit_ctx.status = "invalid_request"
        audit_ctx.http_status = 400
        audit_ctx.latency_ms = latency_ms
        await write_audit_record(audit_ctx, db)
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": "invalid_request", "message": e.message, "request_id": gateway_request_id}},
        )

    except ProviderUnavailableError as e:
        # Odmitnuty pozadavek nesmi krátit denni rozpocet.
        if _tpd:
            await _tpd.release()
        latency_ms = int((time.monotonic() - start_time) * 1000)
        audit_ctx.status = "provider_unavailable"
        audit_ctx.http_status = 503
        audit_ctx.latency_ms = latency_ms
        audit_ctx.provider_used = e.provider
        await write_audit_record(audit_ctx, db)
        raise HTTPException(
            status_code=503,
            detail={"error": {"code": "provider_unavailable", "message": e.message, "request_id": gateway_request_id}},
        )

    except ProviderError as e:
        # Odmitnuty pozadavek nesmi krátit denni rozpocet.
        if _tpd:
            await _tpd.release()
        latency_ms = int((time.monotonic() - start_time) * 1000)
        audit_ctx.status = "provider_error"
        audit_ctx.http_status = 502
        audit_ctx.latency_ms = latency_ms
        audit_ctx.provider_used = e.provider
        await write_audit_record(audit_ctx, db)
        raise HTTPException(
            status_code=502,
            detail={"error": {"code": "provider_error", "message": "Provider error occurred", "request_id": gateway_request_id}},
        )

    except HTTPException:
        # Odmitnuty pozadavek nesmi krátit denni rozpocet.
        if _tpd:
            await _tpd.release()
        # Re-raise HTTPExceptions from security/DLP blocks unmodified
        raise

    except Exception:
        # Odmitnuty pozadavek nesmi krátit denni rozpocet.
        if _tpd:
            await _tpd.release()
        latency_ms = int((time.monotonic() - start_time) * 1000)
        logger.exception("Unexpected error for request_id=%s", gateway_request_id)
        audit_ctx.status = "internal_error"
        audit_ctx.http_status = 500
        audit_ctx.latency_ms = latency_ms
        await write_audit_record(audit_ctx, db)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": "internal_error", "message": "An internal error occurred", "request_id": gateway_request_id}},
        )
