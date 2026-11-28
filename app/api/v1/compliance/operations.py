"""Operational compliance endpoints — NIS2 playbook, BCP, exit strategies, key rotation, etc."""

import logging
import os
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.models import ProviderRegistryEntry, SystemConfig
from app.auth.sso import SSOUser, require_role
from app.config.settings import get_settings
from app.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/compliance", tags=["admin-compliance"])


@router.get("/nis2-playbook")
async def nis2_playbook(
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    """Return structured NIS2 incident response template."""
    async def _cfg(key: str) -> str | None:
        row = (await db.execute(select(SystemConfig).where(SystemConfig.key == key))).scalar_one_or_none()
        return str(row.value) if row else None

    incident_contacts = await _cfg("nis2.incident_contacts") or "Not configured"
    csirt_contact = await _cfg("nis2.csirt_contact") or "Not configured"

    return {
        "title": "NIS2 Incident Response Playbook",
        "version": get_settings().app_version,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "phases": {
            "detection": {
                "description": "Identify and confirm the security incident",
                "steps": [
                    "Review SIEM/SOC alerts from configured webhook (alerting.webhook_url)",
                    "Check threshold alert rules for anomalous patterns",
                    "Verify DLP hit events for data exfiltration indicators",
                    "Correlate audit_records for suspicious request patterns",
                    "Confirm incident scope and affected systems",
                ],
            },
            "classification": {
                "description": "Assess severity and impact",
                "severity_levels": [
                    {"level": "critical", "description": "Data breach confirmed, personal data exposed, service fully compromised"},
                    {"level": "high", "description": "Active exploitation detected, potential data exposure, significant service degradation"},
                    {"level": "medium", "description": "Suspicious activity confirmed, no data exposure yet, limited service impact"},
                    {"level": "low", "description": "Anomalous behavior detected, no confirmed exploitation, minimal impact"},
                ],
            },
            "notification_timeline": {
                "reference": "Zákon č. 264/2025 Sb. (ZoKB), vyhlášky č. 408-410/2025 Sb.",
                "steps": [
                    {"step": "initial_report", "deadline": "24 hours from detection", "description": "Prvotní hlášení NÚKIB — základní informace o incidentu"},
                    {"step": "update_report", "deadline": "72 hours from detection", "description": "Doplnění informací o vývoji významného incidentu (24h pro služby vytvářející důvěru)"},
                    {"step": "interim_report", "deadline": "On NUKIB request", "description": "Průběžná zpráva na vyžádání NÚKIB nebo Národního CERT"},
                    {"step": "ongoing_status", "deadline": "Every 30 days if unresolved", "description": "Informace o stavu významného incidentu trvajícího déle než 30 dnů"},
                    {"step": "final_report", "deadline": "After incident resolution", "description": "Závěrečná zpráva po ukončení řešení významného incidentu"},
                ],
                "regime_note": "Rozlišujte vyšší režim (vyhl. 409/2025 — incidenty s kybernetickým původem, kde nelze vyloučit úmysl) a nižší režim (vyhl. 410/2025 — jen významné incidenty).",
            },
            "escalation_contacts": {
                "incident_contacts": incident_contacts,
                "csirt_contact": csirt_contact,
            },
        },
    }


@router.get("/bcp-status")
async def get_bcp_status(
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    """NIS2 Art. 21(c) / DORA Art. 11 — Business continuity status."""
    async def _cfg(key: str) -> str | None:
        row = (await db.execute(select(SystemConfig).where(SystemConfig.key == key))).scalar_one_or_none()
        return str(row.value) if row else None

    settings = get_settings()

    return {
        "rto_hours": await _cfg("bcp.rto_hours") or "Not defined",
        "rpo_hours": await _cfg("bcp.rpo_hours") or "Not defined",
        "last_backup_at": await _cfg("bcp.last_backup_at") or "Not recorded",
        "last_dr_test_at": await _cfg("bcp.last_dr_test_at") or "Not tested",
        "failover_enabled": settings.failover_enabled,
        "retention_policy_days": settings.audit_log_retention_days,
        "backup_script": "scripts/backup.sh",
        "restore_script": "scripts/restore.sh",
    }


@router.get("/exit-strategies")
async def get_exit_strategies(
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    """DORA Art. 28 — structured exit strategy overview for all providers."""
    rows = (await db.execute(
        select(ProviderRegistryEntry).order_by(ProviderRegistryEntry.provider_key)
    )).scalars().all()

    return {"providers": [
        {
            "provider_key": p.provider_key,
            "display_name": p.display_name,
            "data_region": p.data_region,
            "substitutability_score": p.substitutability_score,
            "migration_timeline_days": p.migration_timeline_days,
            "data_portability_format": p.data_portability_format,
            "last_exit_drill_date": p.last_exit_drill_date.isoformat() if p.last_exit_drill_date else None,
            "exit_strategy_notes": p.exit_strategy_notes,
            "has_complete_exit_plan": all([
                p.substitutability_score is not None,
                p.migration_timeline_days is not None,
                p.exit_strategy_notes,
            ]),
        }
        for p in rows
    ]}


@router.get("/concentration-risk")
async def get_concentration_risk(
    days: int = Query(default=30, ge=1, le=365),
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    """DORA Art. 30 — provider concentration risk analysis."""
    from_date = datetime.now(timezone.utc) - timedelta(days=days)

    rows = (await db.execute(text("""
        SELECT provider, COUNT(*) as request_count,
               COALESCE(SUM(total_tokens), 0) as total_tokens
        FROM llm_usage_records
        WHERE timestamp >= :from_date
        GROUP BY provider
        ORDER BY request_count DESC
    """), {"from_date": from_date})).all()

    total_requests = sum(r.request_count for r in rows) or 1
    total_tokens_all = sum(r.total_tokens for r in rows) or 1

    providers = []
    alerts = []
    for r in rows:
        pct_requests = round(100.0 * r.request_count / total_requests, 1)
        pct_tokens = round(100.0 * r.total_tokens / total_tokens_all, 1)
        providers.append({
            "provider": r.provider,
            "request_count": r.request_count,
            "request_pct": pct_requests,
            "total_tokens": r.total_tokens,
            "token_pct": pct_tokens,
        })
        if pct_requests > 70:
            alerts.append(f"High concentration: {r.provider} handles {pct_requests}% of requests")

    return {
        "period_days": days,
        "total_requests": total_requests,
        "providers": providers,
        "concentration_alerts": alerts,
        "risk_level": "high" if alerts else "normal",
    }


@router.get("/review-schedule")
async def get_review_schedule(
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    """Compliance review schedule — tracks when reviews are due."""
    async def _cfg(key: str) -> str | None:
        row = (await db.execute(select(SystemConfig).where(SystemConfig.key == key))).scalar_one_or_none()
        return str(row.value) if row else None

    review_interval = int(await _cfg("compliance.review_interval_days") or "90")
    last_review = await _cfg("compliance.last_review_at")
    last_reviewer = await _cfg("compliance.last_reviewer")

    now = datetime.now(timezone.utc)

    if last_review:
        try:
            last_dt = datetime.fromisoformat(last_review.replace("Z", "+00:00"))
        except Exception:
            last_dt = None
    else:
        last_dt = None

    next_due = (last_dt + timedelta(days=review_interval)) if last_dt else now
    is_overdue = now > next_due

    return {
        "review_interval_days": review_interval,
        "last_review_at": last_review,
        "last_reviewer": last_reviewer,
        "next_due": next_due.isoformat(),
        "is_overdue": is_overdue,
        "days_until_due": max(0, (next_due - now).days) if not is_overdue else 0,
        "days_overdue": (now - next_due).days if is_overdue else 0,
    }


@router.post("/review-schedule/complete")
async def complete_review(
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Mark compliance review as completed."""
    now = datetime.now(timezone.utc).isoformat()
    for key, val in [("compliance.last_review_at", now), ("compliance.last_reviewer", operator.email)]:
        await db.execute(
            text(
                "INSERT INTO system_config (key, value) VALUES (:key, :val) "
                "ON CONFLICT (key) DO UPDATE SET value = :val"
            ),
            {"key": key, "val": val},
        )
    await db.commit()
    logger.info("Compliance review completed", extra={"admin": operator.email})
    return {"completed_at": now, "completed_by": operator.email}


@router.get("/incident-taxonomy")
async def get_incident_taxonomy(
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
):
    """NIS2-aligned incident severity taxonomy with escalation SLAs."""
    return {
        "version": get_settings().app_version,
        "standard": "NIST-aligned, NIS2 Art. 23 timelines",
        "levels": [
            {
                "level": 1,
                "name": "Critical",
                "description": "Service-wide outage, confirmed data breach, complete security compromise",
                "examples": ["All LLM providers unreachable", "PII exfiltration confirmed", "Admin account compromised"],
                "nis2_reporting": {"initial_report": "24h (ZoKB § 264/2025)", "update_report": "72h", "final_report": "After resolution", "reference": "Zákon č. 264/2025 Sb."},
                "gdpr_reporting": "72h to UOOU if personal data involved",
                "escalation_sla": "Immediate — DPO + management notified within 1h",
                "auto_actions": ["fire_alert to all SIEM channels"], "manual_actions": ["create a breach_report via the breach register (POST /v1/admin/compliance/breach) — not automated"],
            },
            {
                "level": 2,
                "name": "High",
                "description": "Single provider outage, DLP bypass detected, unauthorized access attempt succeeded",
                "examples": ["OpenAI API unreachable >30min", "DLP rule bypassed", "Rate limit exhaustion attack"],
                "nis2_reporting": {"initial_report": "24h if significant (ZoKB § 264/2025)", "update_report": "72h if significant", "reference": "Zákon č. 264/2025 Sb."},
                "gdpr_reporting": "Assess if personal data affected",
                "escalation_sla": "4h — security team notified",
                "auto_actions": ["fire_alert", "provider failover if applicable"],
            },
            {
                "level": 3,
                "name": "Medium",
                "description": "Degraded performance, policy violation, anomalous behavior detected",
                "examples": ["Latency >5s for >10min", "Config change without approval", "Anomaly detection trigger"],
                "nis2_reporting": "Not required unless escalated",
                "escalation_sla": "24h — admin review",
                "auto_actions": ["fire_alert", "log to audit trail"],
            },
            {
                "level": 4,
                "name": "Low",
                "description": "Minor issue, no user impact, informational",
                "examples": ["Failed health check (single)", "Rate limit warning threshold", "DLP WARN trigger"],
                "nis2_reporting": "Not required",
                "escalation_sla": "Next business day",
                "auto_actions": ["log only"],
            },
            {
                "level": 5,
                "name": "Informational",
                "description": "Normal operational events for awareness",
                "examples": ["Retention purge completed", "Key rotation performed", "DR test result"],
                "nis2_reporting": "Not applicable",
                "escalation_sla": "No escalation",
                "auto_actions": ["log only"],
            },
        ],
    }


@router.get("/waf-status")
async def get_waf_status(
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    """WAF integration status and configuration."""
    async def _cfg(key: str) -> str | None:
        row = (await db.execute(select(SystemConfig).where(SystemConfig.key == key))).scalar_one_or_none()
        return str(row.value) if row else None

    return {
        "waf_enabled": (await _cfg("waf.enabled") or "false").lower() == "true",
        "waf_provider": await _cfg("waf.provider") or "not_configured",
        "waf_mode": await _cfg("waf.mode") or "detection",
        "documentation": (
            "Configure WAF at the reverse proxy level (Cloudflare, AWS WAF, or nginx ModSecurity). "
            "Set system_config keys: waf.enabled, waf.provider, waf.mode (detection/prevention)."
        ),
    }


@router.get("/failover-drills")
async def get_failover_drills(
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    """Failover/DR drill evidence for auditors."""
    async def _cfg(key: str) -> str | None:
        row = (await db.execute(select(SystemConfig).where(SystemConfig.key == key))).scalar_one_or_none()
        return str(row.value) if row else None

    last_test = await _cfg("bcp.last_dr_test_at")
    rto = await _cfg("bcp.measured_rto_seconds")
    target_rto = await _cfg("bcp.rto_hours")

    meets_target: bool | None = None
    if rto and target_rto and rto.isdigit():
        try:
            meets_target = int(rto) <= int(float(target_rto) * 3600)
        except (ValueError, TypeError):
            meets_target = None

    return {
        "last_drill_at": last_test or "Never tested",
        "measured_rto_seconds": int(rto) if rto and rto.isdigit() else None,
        "target_rto_hours": target_rto or "Not defined",
        "drill_script": "scripts/dr-test.sh",
        "recommendation": "Run DR drill quarterly: ./scripts/dr-test.sh",
        "meets_target": meets_target,
    }


@router.get("/verify-hash-chain")
async def verify_hash_chain(
    limit: int = Query(
        default=10000, ge=1, le=100000,
        description="Batch size for the chain walk, not a ceiling — the whole "
                    "chain is verified in keyset-paginated batches of this size.",
    ),
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Overi auditni retezec. Logika je v `app.audit.verification`, aby ji mohly
    pouzit i dalsi kontroly (napr. overeni obnovy ze zalohy) bez opisovani."""
    from app.audit.verification import verify_chain

    return await verify_chain(db, os.environ.get("AUDIT_HMAC_KEY", ""), limit)


class RotateKeyRequest(BaseModel):
    old_key: str = Field(..., min_length=1)
    new_key: str = Field(..., min_length=1)


@router.post("/rotate-encryption-key")
async def rotate_encryption_key_endpoint(
    body: RotateKeyRequest,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Rotate CONFIG_ENCRYPTION_KEY for Fernet-encrypted `system_config` values.

    Re-encrypts exactly `alerting.auth_header` and `siem.auth_token`
    (see `app.crypto_rotation._SENSITIVE_KEYS`). It does NOT re-encrypt
    `client_provider_credentials.encrypted_secret`: after the env key
    changes, those credentials fail loudly with `CredentialError` and must
    be re-saved via the admin API.
    """
    from app.crypto_rotation import rotate_encryption_key
    result = await rotate_encryption_key(db, body.old_key, body.new_key)
    logger.info("Encryption key rotation", extra={"admin": operator.email, "result": result})
    return result


@router.get("/anomaly-baselines")
async def get_anomaly_baselines(
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
):
    """Per-client behavioral baselines for anomaly detection."""
    from app.observability.anomaly import get_baselines
    return {"baselines": await get_baselines()}
