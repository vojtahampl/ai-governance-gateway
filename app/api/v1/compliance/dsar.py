"""DSAR (Data Subject Access Request) endpoints — GDPR Art. 15-17, Art. 20."""

import json
import logging
import uuid
from datetime import datetime, timezone
from decimal import Decimal

from fastapi import APIRouter, Depends, Path, Query
from fastapi.responses import Response
from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.models import AuditRecord
from app.auth.sso import SSOUser, require_role
from app.conversations.models import Conversation
from app.database import get_db
from app.usage.models import LlmUsageRecord

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/compliance", tags=["admin-compliance"])

# Audit fields that are tamper-evidence metadata, not the subject's personal
# data — excluded from the Art. 15(3) record copy.
_AUDIT_INTEGRITY_FIELDS = frozenset({"record_hash", "prev_hash", "hash_version"})


def _row_to_dict(row, exclude: frozenset = frozenset()) -> dict:
    """Serialize an ORM row to a JSON-safe dict — the record-level copy GDPR
    Art. 15(3) requires, not merely a count. `exclude` drops columns that are
    not the subject's data."""
    out: dict = {}
    for col in row.__table__.columns:
        if col.name in exclude:
            continue
        value = getattr(row, col.name)
        if isinstance(value, uuid.UUID):
            value = str(value)
        elif isinstance(value, datetime):
            value = value.isoformat()
        elif isinstance(value, Decimal):
            value = str(value)
        out[col.name] = value
    return out


@router.get("/dsar/{client_id}")
async def dsar_export(
    client_id: uuid.UUID = Path(...),
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Export all metadata for a client (DSAR / GDPR Art. 15)."""
    # Audit records for this client
    audit_stmt = select(AuditRecord).where(AuditRecord.client_id == client_id)
    audit_rows = (await db.execute(audit_stmt)).scalars().all()

    # Usage records for this client
    usage_stmt = select(LlmUsageRecord).where(LlmUsageRecord.client_id == client_id)
    usage_rows = (await db.execute(usage_stmt)).scalars().all()

    # Conversation content (playground) — linked by user_email, not client_id
    user_emails = sorted({
        r.user_email for r in list(audit_rows) + list(usage_rows)
        if r.user_email
    })
    conv_rows: list = []
    if user_emails:
        conv_rows = list((await db.execute(
            select(Conversation).where(Conversation.user_email.in_(user_emails))
        )).scalars().all())

    # Aggregate
    audit_dates = [r.timestamp for r in audit_rows if r.timestamp]
    usage_dates = [r.timestamp for r in usage_rows if r.timestamp]
    conv_dates = [r.created_at for r in conv_rows if r.created_at]
    all_dates = audit_dates + usage_dates + conv_dates

    models_used = sorted({r.model_requested for r in audit_rows if r.model_requested})

    result = {
        "client_id": str(client_id),
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "exported_by": operator.email,
        "audit_records": {
            "count": len(audit_rows),
            "records": [_row_to_dict(r, exclude=_AUDIT_INTEGRITY_FIELDS) for r in audit_rows],
            "date_range": {
                "earliest": min(audit_dates).isoformat() if audit_dates else None,
                "latest": max(audit_dates).isoformat() if audit_dates else None,
            },
        },
        "usage_records": {
            "count": len(usage_rows),
            "records": [_row_to_dict(r) for r in usage_rows],
            "date_range": {
                "earliest": min(usage_dates).isoformat() if usage_dates else None,
                "latest": max(usage_dates).isoformat() if usage_dates else None,
            },
        },
        "conversations": {
            "count": len(conv_rows),
            "records": [_row_to_dict(r) for r in conv_rows],
            "note": "Playground chat history — contains full prompt and response content. Linked via user_email.",
            "date_range": {
                "earliest": min(conv_dates).isoformat() if conv_dates else None,
                "latest": max(conv_dates).isoformat() if conv_dates else None,
            },
        },
        "models_used": models_used,
        "total_records": len(audit_rows) + len(usage_rows) + len(conv_rows),
        "overall_date_range": {
            "earliest": min(all_dates).isoformat() if all_dates else None,
            "latest": max(all_dates).isoformat() if all_dates else None,
        },
    }

    logger.info(
        "DSAR export executed",
        extra={
            "client_id": str(client_id),
            "admin": operator.email,
            "audit_count": len(audit_rows),
            "usage_count": len(usage_rows),
        },
    )
    return result


@router.get("/dsar/by-email/{email}")
async def dsar_export_by_email(
    email: str = Path(..., pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$"),
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Export all metadata for a user by email (DSAR / GDPR Art. 15)."""
    # Usage records by email
    usage_rows = (await db.execute(
        select(LlmUsageRecord).where(LlmUsageRecord.user_email == email)
    )).scalars().all()

    # Audit records by email (if populated)
    audit_rows = (await db.execute(
        select(AuditRecord).where(AuditRecord.user_email == email)
    )).scalars().all()

    # Conversation content (playground)
    conv_rows = (await db.execute(
        select(Conversation).where(Conversation.user_email == email)
    )).scalars().all()

    audit_dates = [r.timestamp for r in audit_rows if r.timestamp]
    usage_dates = [r.timestamp for r in usage_rows if r.timestamp]
    conv_dates = [r.created_at for r in conv_rows if r.created_at]
    all_dates = audit_dates + usage_dates + conv_dates
    models_used = sorted({r.model for r in usage_rows if r.model})

    result = {
        "subject_email": email,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "exported_by": operator.email,
        "audit_records": {
            "count": len(audit_rows),
            "records": [_row_to_dict(r, exclude=_AUDIT_INTEGRITY_FIELDS) for r in audit_rows],
            "date_range": {
                "earliest": min(audit_dates).isoformat() if audit_dates else None,
                "latest": max(audit_dates).isoformat() if audit_dates else None,
            },
        },
        "usage_records": {
            "count": len(usage_rows),
            "records": [_row_to_dict(r) for r in usage_rows],
            "date_range": {
                "earliest": min(usage_dates).isoformat() if usage_dates else None,
                "latest": max(usage_dates).isoformat() if usage_dates else None,
            },
        },
        "conversations": {
            "count": len(conv_rows),
            "records": [_row_to_dict(r) for r in conv_rows],
            "note": "Playground chat history — contains full prompt and response content",
            "date_range": {
                "earliest": min(conv_dates).isoformat() if conv_dates else None,
                "latest": max(conv_dates).isoformat() if conv_dates else None,
            },
        },
        "models_used": models_used,
        "total_records": len(audit_rows) + len(usage_rows) + len(conv_rows),
        "overall_date_range": {
            "earliest": min(all_dates).isoformat() if all_dates else None,
            "latest": max(all_dates).isoformat() if all_dates else None,
        },
    }

    logger.info(
        "DSAR export by email executed",
        extra={"subject_email": email, "admin": operator.email,
               "audit_count": len(audit_rows), "usage_count": len(usage_rows)},
    )
    return result


@router.post("/dsar/erasure/{client_id}")
async def dsar_erasure(
    client_id: uuid.UUID = Path(...),
    confirm: bool = Query(default=False),
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Anonymize all PII for a client (GDPR Art. 17). Use ?confirm=true to execute."""
    # Count what would be affected
    audit_count = (await db.execute(
        select(func.count()).select_from(AuditRecord).where(AuditRecord.client_id == client_id)
    )).scalar() or 0
    usage_count = (await db.execute(
        select(func.count()).select_from(LlmUsageRecord).where(LlmUsageRecord.client_id == client_id)
    )).scalar() or 0

    # Find associated emails for conversation lookup
    user_emails: set = set()
    email_rows = (await db.execute(
        select(AuditRecord.user_email).where(
            AuditRecord.client_id == client_id, AuditRecord.user_email.is_not(None)
        ).distinct()
    )).scalars().all()
    user_emails.update(email_rows)
    email_rows2 = (await db.execute(
        select(LlmUsageRecord.user_email).where(
            LlmUsageRecord.client_id == client_id, LlmUsageRecord.user_email.is_not(None)
        ).distinct()
    )).scalars().all()
    user_emails.update(email_rows2)

    conv_count = 0
    if user_emails:
        conv_count = (await db.execute(
            select(func.count()).select_from(Conversation).where(
                Conversation.user_email.in_(sorted(user_emails))
            )
        )).scalar() or 0

    if not confirm:
        return {
            "mode": "dry_run",
            "client_id": str(client_id),
            "audit_records_affected": audit_count,
            "usage_records_affected": usage_count,
            "conversations_affected": conv_count,
            "message": "Add ?confirm=true to execute erasure. This action is irreversible.",
        }

    # Execute erasure
    await db.execute(
        update(AuditRecord).where(AuditRecord.client_id == client_id)
        .values(user_email=None, key_prefix=None, client_request_id=None,
                use_case=None, security_pattern_ids=None, data_region=None)
    )
    await db.execute(
        update(LlmUsageRecord).where(LlmUsageRecord.client_id == client_id)
        .values(user_email=None, user_name=None)
    )
    # Delete conversations (contain full content — anonymization insufficient)
    if user_emails:
        await db.execute(
            delete(Conversation).where(Conversation.user_email.in_(sorted(user_emails)))
        )
    await db.commit()

    logger.info("DSAR erasure executed", extra={
        "client_id": str(client_id), "admin": operator.email,
        "audit_records_anonymized": audit_count, "usage_records_anonymized": usage_count,
        "conversations_deleted": conv_count,
    })

    return {
        "mode": "executed",
        "client_id": str(client_id),
        "erased_at": datetime.now(timezone.utc).isoformat(),
        "erased_by": operator.email,
        "audit_records_anonymized": audit_count,
        "usage_records_anonymized": usage_count,
        "conversations_deleted": conv_count,
        "note": (
            "Content-bearing PII columns set to NULL; conversation rows deleted. "
            "Those columns are HMAC-covered, so `verify-hash-chain` will report a "
            "mismatch at each erased audit record until crypto-shredding (canonical "
            "v3) lands — this is expected, not tampering; the chain linkage "
            "(prev_hash/record_hash) is preserved. (audit 2G2)"
        ),
    }


@router.post("/dsar/erasure/by-email/{email}")
async def dsar_erasure_by_email(
    email: str = Path(..., pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$"),
    confirm: bool = Query(default=False),
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Anonymize all PII for a user by email (GDPR Art. 17). Use ?confirm=true to execute."""
    # Count what would be affected. Match case-insensitively (audit 2G2): an
    # IdP may present `Jan.Novak@…` while rows carry `jan.novak@…`, and an exact
    # match would silently erase nothing and report 0.
    email_l = email.lower()
    audit_count = (await db.execute(
        select(func.count()).select_from(AuditRecord)
        .where(func.lower(AuditRecord.user_email) == email_l)
    )).scalar() or 0
    usage_count = (await db.execute(
        select(func.count()).select_from(LlmUsageRecord)
        .where(func.lower(LlmUsageRecord.user_email) == email_l)
    )).scalar() or 0
    conv_count = (await db.execute(
        select(func.count()).select_from(Conversation)
        .where(func.lower(Conversation.user_email) == email_l)
    )).scalar() or 0

    if not confirm:
        return {
            "mode": "dry_run",
            "subject_email": email,
            "audit_records_affected": audit_count,
            "usage_records_affected": usage_count,
            "conversations_affected": conv_count,
            "message": "Add ?confirm=true to execute erasure. This action is irreversible.",
        }

    # Execute erasure (case-insensitive, matching the counts above — audit 2G2)
    await db.execute(
        update(AuditRecord).where(func.lower(AuditRecord.user_email) == email_l)
        .values(user_email=None, key_prefix=None, client_request_id=None,
                use_case=None, security_pattern_ids=None, data_region=None)
    )
    await db.execute(
        update(LlmUsageRecord).where(func.lower(LlmUsageRecord.user_email) == email_l)
        .values(user_email=None, user_name=None)
    )
    # Delete conversations (contain full content — anonymization insufficient)
    await db.execute(
        delete(Conversation).where(func.lower(Conversation.user_email) == email_l)
    )
    await db.commit()

    logger.info("DSAR erasure by email executed", extra={
        "email": email, "admin": operator.email,
        "audit_anonymized": audit_count, "usage_anonymized": usage_count,
        "conversations_deleted": conv_count,
    })

    return {
        "mode": "executed",
        "subject_email": email,
        "erased_at": datetime.now(timezone.utc).isoformat(),
        "erased_by": operator.email,
        "audit_records_anonymized": audit_count,
        "usage_records_anonymized": usage_count,
        "conversations_deleted": conv_count,
        "note": (
            "Content-bearing PII columns set to NULL; conversation rows deleted. "
            "Those columns are HMAC-covered, so `verify-hash-chain` will report a "
            "mismatch at each erased audit record until crypto-shredding (canonical "
            "v3) lands — this is expected, not tampering; the chain linkage "
            "(prev_hash/record_hash) is preserved. (audit 2G2)"
        ),
    }


@router.get("/dsar/{client_id}/portable")
async def dsar_portable_export(
    client_id: uuid.UUID = Path(...),
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Machine-readable data portability export (GDPR Art. 20)."""
    # Fetch all records
    audit_rows = (await db.execute(
        select(AuditRecord).where(AuditRecord.client_id == client_id)
        .order_by(AuditRecord.timestamp.asc())
    )).scalars().all()

    usage_rows = (await db.execute(
        select(LlmUsageRecord).where(LlmUsageRecord.client_id == client_id)
        .order_by(LlmUsageRecord.timestamp.asc())
    )).scalars().all()

    records: list[dict] = []
    for r in audit_rows:
        records.append({
            "type": "audit_record",
            "timestamp": r.timestamp.isoformat() if r.timestamp else None,
            "request_id": r.request_id,
            "model": r.model_requested,
            "provider": r.provider_used,
            "status": r.status,
            "tokens": {"prompt": r.prompt_tokens, "completion": r.completion_tokens, "total": r.total_tokens},
            "latency_ms": r.latency_ms,
        })
    for u in usage_rows:
        records.append({
            "type": "usage_record",
            "timestamp": u.timestamp.isoformat() if u.timestamp else None,
            "request_id": u.request_id,
            "model": u.model,
            "provider": u.provider,
            "tokens": {"input": u.input_tokens, "output": u.output_tokens, "total": u.total_tokens},
        })

    records.sort(key=lambda x: x.get("timestamp") or "")

    data = json.dumps({
        "@context": "https://schema.org",
        "@type": "DataFeed",
        "name": f"AI Governance Gateway — Data Export for client {client_id}",
        "dateCreated": datetime.now(timezone.utc).isoformat(),
        "creator": operator.email,
        "dataFeedElement": records,
        "description": (
            "Machine-readable personal data export per GDPR Article 20. "
            "Contains request metadata only — no prompt/response content is stored."
        ),
    }, indent=2, default=str)

    logger.info("DSAR portable export", extra={
        "client_id": str(client_id), "admin": operator.email, "records": len(records),
    })

    return Response(
        content=data,
        media_type="application/ld+json",
        headers={"Content-Disposition": f'attachment; filename="data-export-{client_id}.jsonld"'},
    )
