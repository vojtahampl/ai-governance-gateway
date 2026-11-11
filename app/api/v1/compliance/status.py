"""Compliance status dashboard — dynamic evaluation of governance controls."""

import logging
import os

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.models import (
    ApprovalPolicy,
    ConfigChangeLog,
    DlpRule,
    ProviderRegistryEntry,
    SystemConfig,
)
from app.audit.models import AuditRecord
from app.auth.sso import SSOUser, require_role
from app.compliance.breach_models import BreachReport
from app.config.settings import get_settings
from app.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/compliance", tags=["admin-compliance"])


@router.get("/status")
async def get_compliance_status(
    operator: SSOUser = Depends(require_role("gateway_admin", "dlp_admin", "rate_limit_admin", "config_viewer", "config_approver")),
    db: AsyncSession = Depends(get_db),
):
    controls = []

    # 1. Audit trail
    audit_count = (await db.execute(select(func.count()).select_from(ConfigChangeLog))).scalar() or 0
    controls.append({
        "id": "audit_trail",
        "name": "Configuration Audit Trail",
        "status": "active" if audit_count > 0 else "inactive",
        "detail": f"{audit_count} change records",
        "frameworks": ["ISO 27001 A.8.15"],
    })

    # 2. Approval workflow
    approval_policies = (await db.execute(
        select(func.count()).select_from(ApprovalPolicy).where(ApprovalPolicy.enabled.is_(True))
    )).scalar() or 0
    controls.append({
        "id": "approval_workflow",
        "name": "Change Approval (Four-Eyes)",
        "status": "active" if approval_policies > 0 else "inactive",
        "detail": f"{approval_policies} active approval policies",
        "frameworks": ["ISO 27001 A.5.3", "NIS2"],
    })

    # 3. DLP — input scan
    dlp_rules = (await db.execute(
        select(func.count()).select_from(DlpRule).where(DlpRule.enabled.is_(True))
    )).scalar() or 0
    controls.append({
        "id": "dlp_input",
        "name": "Input DLP Scanning",
        "status": "active" if dlp_rules > 0 else "inactive",
        "detail": f"{dlp_rules} active rules",
        "frameworks": ["Data Protection", "GDPR Art. 32"],
    })

    # 4. DLP — output scan
    output_mode_row = await db.execute(select(SystemConfig).where(SystemConfig.key == "security.output_validator_mode"))
    output_row = output_mode_row.scalar_one_or_none()
    output_mode = output_row.value if output_row else "block"
    controls.append({
        "id": "dlp_output",
        "name": "Output DLP Scanning",
        "status": "active" if output_mode != "off" else "inactive",
        "detail": f"Mode: {output_mode}",
        "frameworks": ["Data Protection", "AI Safety"],
    })

    # 5. Injection detection
    threshold_row = await db.execute(select(SystemConfig).where(SystemConfig.key == "security.block_threshold"))
    threshold = threshold_row.scalar_one_or_none()
    threshold_val = threshold.value if threshold else "high"
    injection_active = bool(threshold_val and str(threshold_val).lower() != "off")
    controls.append({
        "id": "injection_detection",
        "name": "Prompt Injection Detection",
        "status": "active" if injection_active else "inactive",
        "detail": f"Block threshold: {threshold_val}" if injection_active else "Detection disabled (threshold: off)",
        "frameworks": ["AI Safety", "OWASP LLM Top 10"],
    })

    # 6. Rate limiting (always on — enforced in code)
    settings = get_settings()
    controls.append({
        "id": "rate_limiting",
        "name": "Rate Limiting",
        "status": "active",
        "detail": f"3 tiers (restricted={settings.rate_limit_restricted_rpm}, standard={settings.rate_limit_standard_rpm}, premium={settings.rate_limit_premium_rpm} rpm) + per-client overrides",
        "frameworks": ["Availability", "DoS Protection"],
    })

    # 7. RBAC
    controls.append({
        "id": "rbac",
        "name": "Role-Based Access Control",
        "status": "active",
        "detail": "6 roles (admin, dlp_admin, rate_limit_admin, viewer, approver, user)",
        "frameworks": ["ISO 27001 A.5.3", "NIS2"],
    })

    # 8. Alerting / SIEM
    alerting_row = await db.execute(select(SystemConfig).where(SystemConfig.key == "alerting.webhook_url"))
    alerting = alerting_row.scalar_one_or_none()
    has_alerting = bool(alerting and alerting.value)
    controls.append({
        "id": "siem_alerting",
        "name": "SIEM / SOC Alerting",
        "status": "active" if has_alerting else "inactive",
        "detail": "Webhook configured" if has_alerting else "No webhook configured",
        "frameworks": ["NIS2", "ISO 27035"],
    })

    # 9. Data residency
    provider_count = (await db.execute(
        select(func.count()).select_from(ProviderRegistryEntry)
    )).scalar() or 0
    controls.append({
        "id": "data_residency",
        "name": "Data Residency Visibility",
        "status": "active" if provider_count > 0 else "inactive",
        "detail": f"{provider_count} providers with region tagging",
        "frameworks": ["GDPR", "NIS2", "Data Sovereignty"],
    })

    # 10. Tamper-evident audit
    hmac_configured = bool(os.environ.get("AUDIT_HMAC_KEY"))
    hashed_count = 0
    if hmac_configured:
        hashed_count = (await db.execute(
            select(func.count()).select_from(AuditRecord).where(AuditRecord.record_hash.is_not(None))
        )).scalar() or 0
    controls.append({
        "id": "tamper_evident",
        "name": "Tamper-Evident Audit Trail",
        "status": "active" if hashed_count > 0 else "inactive" if not hmac_configured else "configured",
        "detail": f"HMAC-SHA256 hash chain ({hashed_count} records)" if hashed_count > 0 else "AUDIT_HMAC_KEY not configured" if not hmac_configured else "Key configured, no hashed records yet",
        "frameworks": ["ISO 27001 A.8.15"],
    })

    # 11. Human oversight
    controls.append({
        "id": "human_oversight",
        "name": "Human Oversight",
        "status": "active",
        "detail": "Deployer tooling: DLP auto-block, transparency headers, approval workflow. Per-output human review is deployer's responsibility.",
        "frameworks": ["EU AI Act Art. 14 (deployer tooling)", "EU AI Act Art. 26"],
    })

    # 12. Data subject rights
    controls.append({
        "id": "data_subject_rights",
        "name": "Data Subject Rights (GDPR Art. 15-17)",
        "status": "active",
        "detail": "DSAR access + erasure endpoints (by client_id and email)",
        "frameworks": ["GDPR Art. 15", "GDPR Art. 17"],
    })

    # 13. Breach management
    breach_count = (await db.execute(
        select(func.count()).select_from(BreachReport)
    )).scalar() or 0
    controls.append({
        "id": "breach_management",
        "name": "Breach Register (GDPR/NIS2)",
        "status": "active",
        "detail": f"{breach_count} reports, 24h/72h timeline tracking",
        "frameworks": ["GDPR Art. 33-34", "NIS2 Art. 23"],
    })

    return {
        "controls": controls,
        "disclaimer": "This is an indicative compliance overview, not a formal compliance assessment. Consult your compliance team for authoritative interpretation.",
        "mapping_version": get_settings().app_version,
    }
