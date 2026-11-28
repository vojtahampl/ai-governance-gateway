"""
Admin proxy endpoints — protected by SSO identity headers (X-Auth-Request-*)
set by the trusted identity proxy (oauth2-proxy); see app/auth/sso.py.
"""
import asyncio
import json
import logging
import time as _time
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app import dlp
from app.adapters.azure_openai_adapter import invalidate_azure_token_cache
from app.adapters.base import Message as AdapterMessage
from app.adapters.base import NormalizedRequest
from app.adapters.registry import get_adapter
from app.audit.service import AuditContext, write_audit_record
from app.auth.sso import SSOUser, require_role
from app.config.model_registry import MODEL_REGISTRY, get_model_config
from app.config.settings import get_settings
from app.database import get_db
from app.exceptions import (
    ContainmentError,
    ProviderError,
    ProviderUnavailableError,
    RateLimitError,
)
from app.observability.health_cache import invalidate_health_cache
from app.rate_limiter.service import (
    check_and_increment_rpm,
    check_tpd_budget,
    get_redis,
    increment_tpd,
)
from app.security.classifier import classify_messages as _classify_messages
from app.security.output_validator import validate_output
from app.security.policy import evaluate_policy as _evaluate_policy
from app.security.scanner import scan_content as _scan_content
from app.usage.pricing import invalidate_pricing_cache
from app.usage.service import UsageContext, record_usage

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin", tags=["admin"])

_DEFAULT_MODEL = "claude-opus-4-6"
_ADMIN_UI_SYSTEM = "Vždy odpovídej česky, bez ohledu na jazyk otázky."


# ── Helpers (extracted from proxy_chat for testability) ──────────────────────


def _parse_messages(messages_json: str, request_id: str) -> list[AdapterMessage]:
    """Parse and validate JSON-encoded messages from the admin UI."""
    try:
        raw = json.loads(messages_json)
        if not isinstance(raw, list) or len(raw) == 0:
            raise ValueError("messages must be a non-empty array")
        result = []
        for m in raw:
            role = m.get("role", "")
            content = m.get("content", "")
            if role not in ("system", "user", "assistant"):
                raise ValueError(f"Invalid role: {role!r}")
            if not content:
                raise ValueError("Empty message content")
            result.append(AdapterMessage(role=role, content=content))
        return result
    except (json.JSONDecodeError, ValueError) as exc:
        raise HTTPException(
            status_code=422,
            detail={"error": {"code": "invalid_request", "message": str(exc), "request_id": request_id}},
        )


async def _process_files(
    files: list[UploadFile], request_id: str,
) -> list[tuple[str, str]]:
    """Read, validate, and extract text from uploaded files. Returns (filename, text) pairs."""
    if len(files) > dlp.MAX_FILES:
        raise HTTPException(
            status_code=422,
            detail={"error": {"code": "too_many_files", "message": f"Maximum {dlp.MAX_FILES} files per request.", "request_id": request_id}},
        )

    file_texts: list[tuple[str, str]] = []
    total_size = 0
    for upload in files:
        content_bytes = await upload.read()
        total_size += len(content_bytes)
        if total_size > dlp.MAX_TOTAL_SIZE:
            raise HTTPException(
                status_code=422,
                detail={"error": {"code": "total_size_exceeded", "message": f"Total file size exceeds {dlp.MAX_TOTAL_SIZE // (1024 * 1024)} MB.", "request_id": request_id}},
            )
        try:
            extracted = dlp.extract_text(content_bytes, upload.filename or "file")
            file_texts.append((upload.filename or "file", extracted))
        except dlp.ExtractionError as exc:
            raise HTTPException(
                status_code=422,
                detail={"error": {"code": "unsupported_file", "message": str(exc), "request_id": request_id}},
            )
    return file_texts


async def _run_dlp_scan(
    parsed_messages: list[AdapterMessage],
    file_texts: list[tuple[str, str]],
    provider_type: str,
    request_id: str,
    db: AsyncSession,
) -> dlp.DlpVerdict:
    """Run DLP scan on messages and files. Raises HTTPException on BLOCK.

    Pouziva DB-backed variantu, tedy SPRAVOVANOU sadu pravidel. Drive se tu
    volalo sync `dlp.scan_text` + `dlp.evaluate` nad env fallbackem, takze
    pravidlo zalozene v adminu ani policy override na tuhle cestu NEDOSAHLY —
    a je to zaroven cesta, ktera uklada obsah konverzaci.
    """
    from app.dlp.detector import scan_text_async
    from app.dlp.policy import evaluate_async

    scan_results = []
    prompt_text = " ".join(m.content for m in parsed_messages)  # scan all roles (FIND-004)
    scan_results.append(await scan_text_async(prompt_text, location="prompt", db=db))
    for filename, text in file_texts:
        scan_results.append(await scan_text_async(text, location=filename, db=db))

    verdict = await evaluate_async(scan_results, provider_type=provider_type, db=db)

    logger.info(
        "DLP scan completed",
        extra={
            "request_id": request_id,
            "dlp_action": verdict.action,
            "dlp_message_code": verdict.message_code,
            "dlp_categories": verdict.categories,
            "dlp_source": verdict.source,
            "file_count": len(file_texts),
            "provider_type": provider_type,
            "was_forwarded": verdict.action != "BLOCK",
        },
    )

    if verdict.action == "BLOCK":
        raise HTTPException(
            status_code=422,
            detail={"error": {"code": "dlp_blocked", "message": "Request blocked by data protection policy.", "request_id": request_id, "dlp": verdict.as_dict()}},
        )
    return verdict


def _build_prompt(
    parsed_messages: list[AdapterMessage],
    file_texts: list[tuple[str, str]],
) -> list[AdapterMessage]:
    """Build the full prompt with system message and optional file context."""
    system_messages = [AdapterMessage(role="system", content=_ADMIN_UI_SYSTEM)]
    extra_context: list[AdapterMessage] = []
    if file_texts:
        ctx_parts = [f"=== {fn} ===\n{text[:50_000]}" for fn, text in file_texts]
        extra_context = [
            AdapterMessage(role="user", content="[Attached files — use as context for the question below]\n\n" + "\n\n".join(ctx_parts)),
            AdapterMessage(role="assistant", content="Understood. I will use the attached content."),
        ]
    return system_messages + extra_context + parsed_messages


async def _persist_conversation(
    db: AsyncSession,
    user: SSOUser,
    conversation_id: str | None,
    raw_messages: list[dict],
    assistant_content: str,
    model_id: str,
    provider: str,
) -> str | None:
    """Save or update conversation. Returns conversation ID or None on failure."""
    try:
        from sqlalchemy import select as sa_select

        from app.conversations.models import Conversation

        now_ts = datetime.now(timezone.utc).isoformat()
        user_msg = {"role": "user", "content": raw_messages[-1].get("content", ""), "timestamp": now_ts}
        asst_msg = {"role": "assistant", "content": assistant_content, "timestamp": now_ts}

        if conversation_id:
            conv_result = await db.execute(
                sa_select(Conversation).where(
                    Conversation.id == uuid.UUID(conversation_id),
                    Conversation.user_email == user.email,
                )
            )
            conv = conv_result.scalar_one_or_none()
            if conv:
                conv.messages = conv.messages + [user_msg, asst_msg]
                conv.message_count = len(conv.messages)
                conv.model = model_id
                conv.provider = provider
                conv.updated_at = datetime.now(timezone.utc)
                await db.commit()
                return str(conv.id)
            return None
        else:
            title = raw_messages[-1].get("content", "New conversation")[:80]
            conv = Conversation(
                user_email=user.email, title=title, model=model_id, provider=provider,
                messages=[user_msg, asst_msg], message_count=2,
            )
            db.add(conv)
            await db.commit()
            await db.refresh(conv)
            return str(conv.id)
    except Exception as e:
        logger.warning("Failed to persist conversation: %s", e)
        return None


# ── Endpoints ────────────────────────────────────────────────────────────────


class AdminModelInfo(BaseModel):
    id: str
    provider: str


class AdminModelsResponse(BaseModel):
    models: list[AdminModelInfo]


@router.get("/models", response_model=AdminModelsResponse)
async def list_admin_models(_user: SSOUser = Depends(require_role("gateway_user", "gateway_admin"))):
    """List models available in the admin UI proxy."""
    settings = get_settings()
    available = []
    for model_id, config in MODEL_REGISTRY.items():
        if not config.enabled:
            continue
        provider = config.provider
        if provider == "anthropic" and settings.anthropic_api_key:
            available.append(AdminModelInfo(id=model_id, provider=provider))
        elif provider == "openai" and settings.openai_api_key:
            available.append(AdminModelInfo(id=model_id, provider=provider))
        elif provider == "azure-openai" and settings.azure_openai_endpoint and settings.azure_openai_client_id:
            available.append(AdminModelInfo(id=model_id, provider=provider))
        elif provider == "ollama-local":
            available.append(AdminModelInfo(id=model_id, provider=provider))
    return AdminModelsResponse(models=available)


@router.post("/proxy/chat")
async def proxy_chat(
    messages: str = Form(..., description="JSON-encoded list of {role, content} objects"),
    model: str = Form(default=_DEFAULT_MODEL),
    max_tokens: int | None = Form(default=None),
    temperature: float | None = Form(default=None),
    conversation_id: str | None = Form(default=None, description="Conversation ID for history persistence"),
    stream: str = Form(default="false", description="Set to 'true' for SSE streaming"),
    files: list[UploadFile] = File(default=[]),
    _user: SSOUser = Depends(require_role("gateway_user", "gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Send a chat request via the selected model with optional file attachments."""
    request_id = str(uuid.uuid4())
    start = _time.monotonic()

    # Tahle cesta UKLADA OBSAH konverzaci a do opravy nepsala zadny auditni zaznam
    # (v celem modulu bylo nula vyskytu slova "audit"), zatimco vykaznictvi uvadi
    # konverzace jako kryte auditem a DSAR. Zaznam se proto zapisuje na KAZDEM
    # vystupu, vcetne odmitnutych.
    audit_ctx = AuditContext(
        request_id=request_id,
        status="unknown",
        http_status=500,
        latency_ms=0,
        use_case="admin_playground",
        model_requested=model,
        user_email=_user.email,
    )

    async def _audit(status: str, http_status: int) -> None:
        audit_ctx.status = status
        audit_ctx.http_status = http_status
        audit_ctx.latency_ms = int((_time.monotonic() - start) * 1000)
        await write_audit_record(audit_ctx, db)

    try:
        return await _proxy_chat_inner(
            request_id=request_id, start=start, audit_ctx=audit_ctx, audit=_audit,
            messages=messages, model=model, max_tokens=max_tokens,
            temperature=temperature, conversation_id=conversation_id, stream=stream,
            files=files, user=_user, db=db,
        )
    except ContainmentError:
        # Containment block is auditable on this path too (audit 2G1); the 503
        # itself is shaped by the global ContainmentError handler.
        await _audit("admin_service_contained", 503)
        raise
    except HTTPException as exc:
        # Odmitnuty pozadavek je taky udalost, kterou ma audit zaznamenat. Drive
        # neexistoval zadny zaznam ani o uspechu, nato o odmitnuti.
        code = "error"
        if isinstance(exc.detail, dict):
            code = exc.detail.get("error", {}).get("code", "error")
        await _audit(f"admin_{code}", exc.status_code)
        raise


async def _proxy_chat_inner(
    *, request_id: str, start: float, audit_ctx, audit, messages: str, model: str,
    max_tokens: int | None, temperature: float | None, conversation_id: str | None,
    stream: str, files: list, user, db: AsyncSession,
):
    _user = user
    # Containment applies to the SSO chat too (audit 2G1): `halted` must stop
    # this path, not only /v1/chat/completions. SSO users are not allow-listed
    # clients, so restricted mode blocks them as well.
    from app.governance import containment as _containment

    await _containment.enforce(db, None)
    raw_messages = json.loads(messages) if isinstance(messages, str) else messages

    # Validate inputs
    parsed_messages = _parse_messages(messages, request_id)
    file_texts = await _process_files(files, request_id)

    # Rate limiting — admin users get premium tier
    try:
        await check_and_increment_rpm(f"sso:{_user.email}", "premium")
        await check_tpd_budget(f"sso:{_user.email}", "premium")
    except RateLimitError as e:
        raise HTTPException(
            status_code=429,
            detail={"error": {"code": "rate_limit_exceeded", "message": "Rate limit exceeded", "request_id": request_id}},
            headers={"Retry-After": str(e.retry_after_seconds)},
        )

    # Security scan — prompt injection detection
    classifications = _classify_messages(parsed_messages)
    scan_result = _scan_content(parsed_messages, classifications)
    sec_decision = _evaluate_policy(scan_result)
    audit_ctx.security_risk_level = scan_result.risk_level
    audit_ctx.security_action = sec_decision.action
    audit_ctx.security_pattern_ids = sec_decision.blocked_pattern_ids or None
    if sec_decision.action == "block":
        logger.warning(
            "Admin proxy: prompt injection BLOCKED",
            extra={"request_id": request_id, "user": _user.email, "risk_level": scan_result.risk_level, "risk_score": scan_result.risk_score},
        )
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": "prompt_injection_detected", "message": "Request blocked by security policy", "request_id": request_id}},
        )

    # Resolve model
    mc = get_model_config(model) or get_model_config(_DEFAULT_MODEL)
    if mc is None:
        raise HTTPException(status_code=422, detail={"error": {"code": "invalid_model", "message": f"Unknown model: {model}", "request_id": request_id}})
    model_id = mc.gateway_id
    provider = mc.provider
    provider_model = mc.provider_model
    provider_type = dlp.PROVIDER_LOCAL if provider == "ollama-local" else dlp.PROVIDER_CLOUD

    # DLP scan
    verdict = await _run_dlp_scan(parsed_messages, file_texts, provider_type, request_id, db)

    # Build prompt and route
    full_messages = _build_prompt(parsed_messages, file_texts)
    adapter = get_adapter(provider)
    norm_req = NormalizedRequest(
        gateway_model_id=model_id, provider_model=provider_model,
        messages=full_messages, max_tokens=max_tokens, temperature=temperature,
    )
    # ── Streaming path ───────────────────────────────────────────────────────
    if stream.lower() == "true":
        async def _sse_stream():
            collected_content = ""
            final_usage = None
            stream_failed = False
            try:
                async for chunk in adapter.stream_complete(norm_req):
                    if chunk.delta_content:
                        collected_content += chunk.delta_content
                        yield f"data: {json.dumps({'delta': chunk.delta_content})}\n\n"
                    if chunk.finish_reason:
                        if chunk.usage:
                            final_usage = chunk.usage
                        yield f"data: {json.dumps({'finish_reason': chunk.finish_reason, 'usage': {'prompt_tokens': chunk.usage.prompt_tokens, 'completion_tokens': chunk.usage.completion_tokens, 'total_tokens': chunk.usage.total_tokens} if chunk.usage else None})}\n\n"
                yield "data: [DONE]\n\n"
            except Exception as e:
                stream_failed = True
                logger.exception("Admin streaming error: %s", e)
                yield f"data: {json.dumps({'error': 'Stream interrupted'})}\n\n"
                yield "data: [DONE]\n\n"

            # Post-stream output validation (can't block mid-stream, log for observability)
            output_scan = validate_output(collected_content)
            if output_scan.risk_level in ("high", "critical"):
                logger.warning(
                    "Admin proxy: output validation flagged streamed response (post-stream, cannot block)",
                    extra={"request_id": request_id, "user": _user.email, "risk_level": output_scan.risk_level, "risk_score": output_scan.risk_score},
                )

            # Post-stream bookkeeping
            latency_ms = int((_time.monotonic() - start) * 1000)
            outcome = "stream_error" if stream_failed else "success"
            if final_usage:
                await increment_tpd(f"sso:{_user.email}", final_usage.total_tokens)
                audit_ctx.prompt_tokens = final_usage.prompt_tokens
                audit_ctx.completion_tokens = final_usage.completion_tokens
                audit_ctx.total_tokens = final_usage.total_tokens
                asyncio.create_task(record_usage(UsageContext(
                    request_id=request_id, provider=provider, model=model_id,
                    input_tokens=final_usage.prompt_tokens, output_tokens=final_usage.completion_tokens,
                    total_tokens=final_usage.total_tokens, latency_ms=latency_ms,
                    # Drive tu bylo "success" natvrdo i u selhaneho streamu.
                    response_status=outcome,
                    user_email=_user.email, user_name=_user.name,
                )))
            audit_ctx.provider_used = provider
            await audit(outcome, 200)

            saved_id = await _persist_conversation(db, _user, conversation_id, raw_messages, collected_content, model_id, provider)
            if saved_id:
                yield f"data: {json.dumps({'conversation_id': saved_id})}\n\n"

        return StreamingResponse(
            _sse_stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    # ── Non-streaming path ───────────────────────────────────────────────────
    try:
        result = await adapter.complete(norm_req)
    except (ProviderError, ProviderUnavailableError):
        audit_ctx.provider_used = provider
        raise HTTPException(
            status_code=502,
            detail={"error": {"code": "provider_error", "message": "Provider error occurred", "request_id": request_id}},
        )

    latency_ms = int((_time.monotonic() - start) * 1000)
    await increment_tpd(f"sso:{_user.email}", result.usage.total_tokens)
    asyncio.create_task(record_usage(UsageContext(
        request_id=request_id, provider=provider, model=model_id,
        input_tokens=result.usage.prompt_tokens, output_tokens=result.usage.completion_tokens,
        total_tokens=result.usage.total_tokens, latency_ms=latency_ms, response_status="success",
        user_email=_user.email, user_name=_user.name,
    )))
    audit_ctx.provider_used = provider
    audit_ctx.prompt_tokens = result.usage.prompt_tokens
    audit_ctx.completion_tokens = result.usage.completion_tokens
    audit_ctx.total_tokens = result.usage.total_tokens

    assistant_content = result.choices[0].message.content if result.choices else ""

    # Output validation — block high/critical risk responses
    output_scan = validate_output(assistant_content)
    if output_scan.risk_level in ("high", "critical"):
        settings = get_settings()
        logger.warning(
            "Admin proxy: output validation BLOCKED response",
            extra={"request_id": request_id, "user": _user.email, "risk_level": output_scan.risk_level, "risk_score": output_scan.risk_score},
        )
        if settings.output_validator_mode == "block":
            raise HTTPException(
                status_code=502,
                detail={"error": {"code": "output_blocked", "message": "Response blocked by output security policy", "request_id": request_id}},
            )

    response = {
        "id": f"gw-admin-{request_id}",
        "model": model_id,
        "provider": provider,
        "choices": [{"index": c.index, "message": {"role": c.message.role, "content": c.message.content}, "finish_reason": c.finish_reason} for c in result.choices],
        "usage": {"prompt_tokens": result.usage.prompt_tokens, "completion_tokens": result.usage.completion_tokens, "total_tokens": result.usage.total_tokens},
        "gateway": {"request_id": request_id},
    }

    if verdict.action == "WARN":
        response["dlp"] = verdict.as_dict()

    saved_id = await _persist_conversation(db, _user, conversation_id, raw_messages, assistant_content, model_id, provider)
    if saved_id:
        response["conversation_id"] = saved_id

    await audit("dlp_warn" if verdict.action == "WARN" else "success", 200)
    return response


@router.post("/cache/clear")
async def clear_all_caches(
    user: SSOUser = Depends(require_role("gateway_admin")),
):
    """Purge all application caches (in-memory + Redis rate-limit counters)."""
    cleared: list[str] = []

    invalidate_pricing_cache()
    cleared.append("pricing")

    invalidate_health_cache()
    cleared.append("health")

    invalidate_azure_token_cache()
    cleared.append("azure_token")

    try:
        redis = get_redis()
        keys = []
        async for key in redis.scan_iter("ratelimit:*"):
            keys.append(key)
        if keys:
            await redis.delete(*keys)
        cleared.append(f"redis_ratelimit ({len(keys)} keys)")
    except Exception as e:
        logger.warning("Failed to clear Redis rate-limit keys: %s", e)
        cleared.append("redis_ratelimit (failed)")

    logger.info("Cache purge by %s: %s", user.email, ", ".join(cleared))
    return {"cleared": cleared}
