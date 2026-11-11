"""Compliance exports — DPIA, ROPA, policy bundle, evidence bundle, FRIA, SoA, SBOM."""

import importlib.metadata
import io
import json
import logging
import zipfile
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query
from fastapi.responses import JSONResponse, Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.models import (
    ApprovalPolicy,
    DlpPolicyOverride,
    DlpRule,
    ProviderRegistryEntry,
    SystemConfig,
)
from app.auth.sso import SSOUser, require_role
from app.compliance.purpose_models import ProcessingPurpose
from app.config.settings import get_settings
from app.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/compliance", tags=["admin-compliance"])

# EU/EEA member states + local deployments — not third-country transfers
_EU_EEA_REGIONS: frozenset[str] = frozenset({
    "EU", "EEA", "LOCAL",
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR",
    "DE", "GR", "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL",
    "PL", "PT", "RO", "SK", "SI", "ES", "SE",
    # EEA non-EU
    "IS", "LI", "NO",
})


def _is_eu_region(region: str) -> bool:
    """Check if a data region is EU/EEA/local (not a third-country transfer)."""
    return (region or "").upper() in _EU_EEA_REGIONS


DPIA_DISCLAIMER = (
    "This export provides data-flow documentation to support DPIA preparation. "
    "It is not a DPIA itself."
)


async def _build_dpia_payload(operator: SSOUser, db: AsyncSession) -> dict:
    """Build the DPIA export data structure from DB."""
    generated_at = datetime.now(timezone.utc).isoformat()

    # Providers
    provider_rows = (await db.execute(
        select(ProviderRegistryEntry).order_by(ProviderRegistryEntry.provider_key)
    )).scalars().all()
    # DLP rules
    dlp_rows = (await db.execute(
        select(DlpRule).where(DlpRule.enabled.is_(True))
    )).scalars().all()
    active_rules_count = len(dlp_rows)
    categories_covered = sorted({r.category for r in dlp_rows})
    rules_summary = [
        {"name": r.name, "category": r.category, "severity": r.severity}
        for r in dlp_rows
    ]

    # DLP policy overrides
    override_rows = (await db.execute(
        select(DlpPolicyOverride)
    )).scalars().all()
    policy_overrides = [
        {"provider_type": o.provider_type, "category": o.category, "action": o.action}
        for o in override_rows
    ]

    # Security controls from system_config
    async def _cfg(key: str) -> str | None:
        row = (await db.execute(select(SystemConfig).where(SystemConfig.key == key))).scalar_one_or_none()
        return str(row.value) if row else None

    output_mode = await _cfg("security.output_validator_mode") or "block"
    block_threshold = await _cfg("security.block_threshold") or "high"

    # Approval workflow active?
    approval_count = (await db.execute(
        select(func.count()).select_from(ApprovalPolicy).where(ApprovalPolicy.enabled.is_(True))
    )).scalar() or 0

    # Build data-flow residency matrix: for each provider, what DLP categories
    # are blocked vs warned — this is the actual data-flow mapping a DPO needs.
    from app.dlp.policy import _BLOCK_BY_PROVIDER, PROVIDER_CLOUD, PROVIDER_LOCAL

    all_dlp_categories = sorted({r.category for r in dlp_rows}) or categories_covered

    # Merge DB overrides with hardcoded defaults
    def _effective_action(ptype: str, category: str) -> str:
        for o in override_rows:
            if o.provider_type == ptype and o.category == category:
                return o.action
        default_block = _BLOCK_BY_PROVIDER.get(ptype, frozenset())
        return "BLOCK" if category in default_block else "WARN"

    data_flow_matrix = []
    for p in provider_rows:
        ptype = PROVIDER_LOCAL if p.provider_type == "local" else PROVIDER_CLOUD
        category_actions = {
            cat: _effective_action(ptype, cat) for cat in all_dlp_categories
        }
        data_flow_matrix.append({
            "provider_key": p.provider_key,
            "display_name": p.display_name,
            "data_region": p.data_region,
            "provider_type": p.provider_type,
            "hosting_entity": p.hosting_entity,
            "personal_data_categories": {
                cat: {
                    "action": action,
                    "description": (
                        f"Data containing {cat} is {'blocked before reaching this provider' if action == 'BLOCK' else 'forwarded with warning logged'}"
                    ),
                }
                for cat, action in category_actions.items()
            },
        })

    # Risk scoring per data flow
    risk_items = []
    for entry in data_flow_matrix:
        pdc = entry.get("personal_data_categories") or {}
        pdc = pdc if isinstance(pdc, dict) else {}
        blocked_cats = sum(1 for v in pdc.values() if isinstance(v, dict) and v.get("action") == "BLOCK")
        total_cats = len(pdc)
        region = entry.get("data_region") or ""
        is_non_eu = not _is_eu_region(str(region))

        likelihood = 2 if is_non_eu else 1
        impact = 3 if total_cats > 0 and blocked_cats < total_cats else 1
        risk_score = likelihood * impact

        risk_items.append({
            "provider": entry.get("provider_key"),
            "likelihood": likelihood,
            "impact": impact,
            "risk_score": risk_score,
            "risk_level": "high" if risk_score >= 6 else "medium" if risk_score >= 3 else "low",
            "mitigations": [f"{blocked_cats}/{total_cats} categories blocked by DLP"] if total_cats > 0 else [],
        })

    return {
        "export_version": get_settings().app_version,
        "generated_at": generated_at,
        "generated_by": operator.email,
        "platform_version": get_settings().app_version,
        "disclaimer": DPIA_DISCLAIMER,
        "data_flow": {
            "residency_matrix": data_flow_matrix,
            "data_categories_processed": [
                {"category": "user_prompts", "description": "Text content sent by consuming applications to LLM providers", "stored_by_platform": "Playground only (API mode: not stored)"},
                {"category": "ai_responses", "description": "Text content returned by LLM providers", "stored_by_platform": "Playground only (API mode: not stored)"},
                {"category": "usage_metadata", "description": "Request metadata: who, when, which model, token counts, latency. No prompt content.", "stored_by_platform": True},
            ],
            "prompt_content_stored": "Playground only (API mode: not stored)",
            "response_content_stored": "Playground only (API mode: not stored)",
        },
        "dlp_controls": {
            "active_rules_count": active_rules_count,
            "categories_covered": categories_covered,
            "rules_summary": rules_summary,
            "policy_overrides": policy_overrides,
        },
        "security_controls": {
            "prompt_injection_detection": True,
            "output_validator_mode": output_mode,
            "block_threshold": block_threshold,
            "rate_limiting": True,
            "rbac_enabled": True,
            "approval_workflow": approval_count > 0,
            "audit_logging": True,
        },
        "human_oversight": {
            "status": "shared_responsibility",
            "gateway_provides": [
                "Automated DLP blocking of high-risk content before delivery",
                "Transparency metadata (provider, model, region) in API responses",
                "Forced transparency for admin-configured high-risk use cases",
                "Approval workflow for configuration changes (four-eyes principle)",
                "Complete audit trail of all requests and responses metadata (API mode) / full conversation content (playground mode)",
            ],
            "deployer_responsibility": [
                "Implementing human review workflows in their application for high-risk AI use cases",
                "Classifying use cases as high-risk per EU AI Act Art. 6",
                "Ensuring human oversight of AI outputs before consequential decisions (Art. 14/26)",
            ],
            "api_mode": "Client application controls response delivery — can implement review queues, approval flows, or human-in-the-loop before showing AI output to end users.",
            "chat_mode": "Built-in chat (playground) delivers responses directly. NOT suitable for high-risk use cases (HR decisions, credit scoring, medical advice). Use API mode with custom review workflow for high-risk scenarios.",
        },
        "risk_assessment": {
            "methodology": "Likelihood (1-3) x Impact (1-3)",
            "items": risk_items,
            "overall_risk": "high" if any(r["risk_score"] >= 6 for r in risk_items) else "medium" if any(r["risk_score"] >= 3 for r in risk_items) else "low",  # type: ignore[operator]
            "requires_prior_consultation": "Indicative flag only — DPO must assess based on full DPIA" if any(r["risk_score"] >= 6 for r in risk_items) else "No high-risk indicators detected",  # type: ignore[operator]
            "note": "This is an indicative risk proxy based on provider data residency and DLP coverage. It does NOT determine Art. 36 prior consultation obligations — that assessment must be made by the data controller's DPO based on the full DPIA context and residual risk evaluation.",
        },
    }


def _render_markdown(data: dict) -> str:
    """Render DPIA export dict as a readable Markdown document."""
    lines: list[str] = []
    lines.append("# DPIA Data-Flow Export")
    lines.append(f"\n> {data['disclaimer']}")
    lines.append(f"\n**Generated at:** {data['generated_at']}  ")
    lines.append(f"**Generated by:** {data['generated_by']}  ")
    lines.append(f"**Platform version:** {data['platform_version']}  ")

    lines.append("\n## Data Flow — Residency Matrix\n")
    lines.append("This section maps which personal data categories flow to which provider/region and what DLP action is taken.\n")
    df = data["data_flow"]
    for p in df.get("residency_matrix", []):
        lines.append(f"### {p['display_name']} ({p['provider_key']})\n")
        lines.append(f"- **Type:** {p['provider_type']}")
        lines.append(f"- **Data region:** {p['data_region']}")
        lines.append(f"- **Hosting entity:** {p['hosting_entity'] or 'N/A'}\n")
        cats = p.get("personal_data_categories", {})
        if cats:
            lines.append("| Data Category | DLP Action | Description |")
            lines.append("|---------------|------------|-------------|")
            for cat, info in cats.items():
                lines.append(f"| {cat} | {info['action']} | {info['description']} |")
            lines.append("")

    lines.append("### Data Categories Processed\n")
    lines.append("| Category | Description | Stored by Platform |")
    lines.append("|----------|-------------|-------------------|")
    for cat in df.get("data_categories_processed", []):
        if isinstance(cat, dict):
            lines.append(f"| {cat['category']} | {cat['description']} | {'Yes' if cat.get('stored_by_platform') else 'No'} |")
        else:
            lines.append(f"| {cat} | — | No |")
    lines.append(f"\n**Prompt content stored by platform:** {'Yes' if df['prompt_content_stored'] else 'No'}")
    lines.append(f"**Response content stored by platform:** {'Yes' if df['response_content_stored'] else 'No'}")

    lines.append("\n## DLP Controls\n")
    dlp = data["dlp_controls"]
    lines.append(f"**Active rules count:** {dlp['active_rules_count']}  ")
    lines.append(f"**Categories covered:** {', '.join(dlp['categories_covered']) or 'None'}  ")

    if dlp["rules_summary"]:
        lines.append("\n### Rules Summary\n")
        lines.append("| Name | Category | Severity |")
        lines.append("|------|----------|----------|")
        for r in dlp["rules_summary"]:
            lines.append(f"| {r['name']} | {r['category']} | {r['severity']} |")

    if dlp["policy_overrides"]:
        lines.append("\n### Policy Overrides\n")
        lines.append("| Provider Type | Category | Action |")
        lines.append("|---------------|----------|--------|")
        for o in dlp["policy_overrides"]:
            lines.append(f"| {o['provider_type']} | {o['category']} | {o['action']} |")
    else:
        lines.append("\n*No custom policy overrides — using built-in defaults.*")

    lines.append("\n## Security Controls\n")
    sc = data["security_controls"]
    lines.append("| Control | Status |")
    lines.append("|---------|--------|")
    lines.append(f"| Prompt Injection Detection | {'Enabled' if sc['prompt_injection_detection'] else 'Disabled'} |")
    lines.append(f"| Output Validator Mode | {sc['output_validator_mode']} |")
    lines.append(f"| Block Threshold | {sc['block_threshold']} |")
    lines.append(f"| Rate Limiting | {'Enabled' if sc['rate_limiting'] else 'Disabled'} |")
    lines.append(f"| RBAC | {'Enabled' if sc['rbac_enabled'] else 'Disabled'} |")
    lines.append(f"| Approval Workflow | {'Enabled' if sc['approval_workflow'] else 'Disabled'} |")
    lines.append(f"| Audit Logging | {'Enabled' if sc['audit_logging'] else 'Disabled'} |")

    return "\n".join(lines) + "\n"


@router.get("/dpia-export")
async def dpia_export(
    format: str = Query(default="json", pattern="^(json|markdown)$"),
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    data = await _build_dpia_payload(operator, db)
    date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    if format == "markdown":
        content = _render_markdown(data).encode()
        filename = f"dpia-export-{date_str}.md"
        return Response(
            content=content,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    filename = f"dpia-export-{date_str}.json"
    return JSONResponse(
        content=data,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


async def _build_ropa_payload(operator: SSOUser, db: AsyncSession) -> dict:
    """Build GDPR Article 30 Record of Processing Activities from DB."""
    generated_at = datetime.now(timezone.utc).isoformat()
    settings = get_settings()

    async def _cfg(key: str) -> str | None:
        row = (await db.execute(select(SystemConfig).where(SystemConfig.key == key))).scalar_one_or_none()
        return str(row.value) if row else None

    # Controller info from system_config
    controller_name = await _cfg("ropa.controller_name") or "Not configured"
    controller_contact = await _cfg("ropa.controller_contact") or "Not configured"
    dpo_contact = await _cfg("ropa.dpo_contact") or "Not configured"
    legal_basis = await _cfg("ropa.legal_basis") or "Legitimate interest / Contract performance"

    # Active providers — recipients
    provider_rows = (await db.execute(
        select(ProviderRegistryEntry)
        .order_by(ProviderRegistryEntry.provider_key)
    )).scalars().all()

    recipients = [
        {
            "name": p.display_name,
            "provider_key": p.provider_key,
            "data_region": p.data_region,
            "purpose": "LLM inference",
        }
        for p in provider_rows
    ]

    third_country_transfers = [
        r for r in recipients if not _is_eu_region(r["data_region"])
    ]

    # Counts for technical/organisational measures
    dlp_rules_active = (await db.execute(
        select(func.count()).select_from(DlpRule).where(DlpRule.enabled.is_(True))
    )).scalar() or 0

    approval_count = (await db.execute(
        select(func.count()).select_from(ApprovalPolicy).where(ApprovalPolicy.enabled.is_(True))
    )).scalar() or 0

    alerting_row = (await db.execute(
        select(SystemConfig).where(SystemConfig.key == "alerting.webhook_url")
    )).scalar_one_or_none()
    siem_integration = bool(alerting_row and alerting_row.value)

    retention_period = f"{settings.audit_log_retention_days} days"

    processing_activity = {
        "activity": "LLM API Request Processing",
        "purpose": (
            "Routing enterprise LLM requests through governed gateway with DLP scanning, "
            "rate limiting, and audit logging"
        ),
        "legal_basis": legal_basis,
        "data_subjects": ["Employees of client organizations", "API consumers"],
        "data_categories": [
            "Request metadata (timestamps, model, token counts)",
            "User identifiers (email, client_id)",
            "DLP scan results",
        ],
        "recipients": [r["name"] for r in recipients],
        "third_country_transfers": [r["name"] for r in third_country_transfers],
        "retention_period": retention_period,
        "technical_measures": [
            "DLP scanning",
            "RBAC",
            "Encryption in transit",
            "Audit logging",
        ],
    }

    # Custom processing purposes from DB
    purpose_rows = (await db.execute(
        select(ProcessingPurpose).order_by(ProcessingPurpose.created_at)
    )).scalars().all()

    processing_activities = [processing_activity]
    for p in purpose_rows:
        processing_activities.append({
            "activity": p.purpose,
            "purpose": p.description or p.purpose,
            "legal_basis": p.lawful_basis,
            "data_categories": p.data_categories or [],
            "retention_period": f"{p.retention_days} days" if p.retention_days else f"{settings.audit_log_retention_days} days (default)",
        })

    return {
        "ropa_version": settings.app_version,
        "generated_at": generated_at,
        "generated_by": operator.email,
        "controller": {
            "name": controller_name,
            "contact": controller_contact,
            "dpo_contact": dpo_contact,
        },
        "processing_activities": processing_activities,
        "recipients": recipients,
        # `True` neni opatreni, je to literal. Co lze merit, se meri; co merit
        # nelze, se oznaci jako zajistene kodem — ne jako dolozene.
        "technical_and_organizational_measures": {
            "dlp_rules_active": dlp_rules_active,
            "rbac_enabled": {"basis": "code_asserted", "detail": "role guards on admin endpoints"},
            "rate_limiting_enabled": {"basis": "code_asserted", "detail": "RPM + daily token budget"},
            "audit_trail_enabled": await _measure_audit_trail(db),
            "approval_workflow_active": approval_count > 0,
            "siem_integration": siem_integration,
        },
    }


async def _measure_audit_trail(db) -> dict:
    """Stav auditniho logu z mereni, ne z literalu `True`.

    `audit_trail_enabled: True` nerikalo nic o tom, jestli je log dolozitelny —
    a nebyl: kanonikal hashe nevazal timestamp, takze verifikace nemohla projit.
    """
    from app.compliance.control_evidence import measure_control

    state = await measure_control("A.8.15", db)
    if state is None:
        return {"basis": "code_asserted", "detail": "audit records are written for every request"}
    return {
        "basis": state.basis,
        "status": state.status,
        "detail": state.evidence,
        **({"contradiction": state.contradiction} if state.contradiction else {}),
    }


def _render_ropa_markdown(data: dict) -> str:
    """Render ROPA export dict as a readable Markdown document."""
    lines: list[str] = []
    lines.append("# GDPR Article 30 — Record of Processing Activities (ROPA)")
    lines.append(f"\n**Generated at:** {data['generated_at']}  ")
    lines.append(f"**Generated by:** {data['generated_by']}  ")
    lines.append(f"**ROPA version:** {data['ropa_version']}  ")

    lines.append("\n## Controller Information\n")
    ctrl = data["controller"]
    lines.append("| Field | Value |")
    lines.append("|-------|-------|")
    lines.append(f"| Name | {ctrl['name']} |")
    lines.append(f"| Contact | {ctrl['contact']} |")
    lines.append(f"| DPO Contact | {ctrl['dpo_contact']} |")

    lines.append("\n## Processing Activities\n")
    for act in data.get("processing_activities", []):
        lines.append(f"### {act['activity']}\n")
        lines.append(f"**Purpose:** {act['purpose']}  ")
        lines.append(f"**Legal basis:** {act.get('legal_basis', 'N/A')}  ")
        lines.append(f"**Retention period:** {act.get('retention_period', 'N/A')}  ")
        if act.get("data_subjects"):
            lines.append(f"\n**Data subjects:** {', '.join(act['data_subjects'])}  ")
        lines.append("\n**Data categories:**")
        for cat in act.get("data_categories", []):
            lines.append(f"- {cat}")
        if act.get("technical_measures"):
            lines.append("\n**Technical measures:**")
            for m in act["technical_measures"]:
                lines.append(f"- {m}")
        if act.get("recipients"):
            lines.append(f"\n**Recipients:** {', '.join(act['recipients'])}  ")
        if act.get("third_country_transfers"):
            lines.append(f"\n**Third-country transfers:** {', '.join(act['third_country_transfers'])}  ")
        else:
            lines.append("\n**Third-country transfers:** None  ")
        lines.append("")

    lines.append("\n## Recipients (LLM Providers)\n")
    if data.get("recipients"):
        lines.append("| Name | Provider Key | Data Region | Purpose |")
        lines.append("|------|--------------|-------------|---------|")
        for r in data["recipients"]:
            lines.append(f"| {r['name']} | {r['provider_key']} | {r['data_region']} | {r['purpose']} |")
    else:
        lines.append("*No active providers configured.*")

    lines.append("\n## Technical and Organizational Measures\n")
    tom = data["technical_and_organizational_measures"]
    lines.append("| Measure | Status |")
    lines.append("|---------|--------|")
    lines.append(f"| DLP Rules Active | {tom['dlp_rules_active']} rules |")
    lines.append(f"| RBAC | {'Enabled' if tom['rbac_enabled'] else 'Disabled'} |")
    lines.append(f"| Rate Limiting | {'Enabled' if tom['rate_limiting_enabled'] else 'Disabled'} |")
    lines.append(f"| Audit Trail | {'Enabled' if tom['audit_trail_enabled'] else 'Disabled'} |")
    lines.append(f"| Approval Workflow | {'Active' if tom['approval_workflow_active'] else 'Inactive'} |")
    lines.append(f"| SIEM Integration | {'Configured' if tom['siem_integration'] else 'Not configured'} |")

    return "\n".join(lines) + "\n"


@router.get("/ropa-export")
async def ropa_export(
    format: str = Query(default="json", pattern="^(json|markdown)$"),
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    data = await _build_ropa_payload(operator, db)
    date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    if format == "markdown":
        content = _render_ropa_markdown(data).encode()
        filename = f"ropa-export-{date_str}.md"
        return Response(
            content=content,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    filename = f"ropa-export-{date_str}.json"
    return JSONResponse(
        content=data,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/policy-bundle")
async def get_policy_bundle(
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    """Download ZIP with governance policy templates pre-filled from config."""
    settings = get_settings()

    async def _cfg(key: str) -> str | None:
        row = (await db.execute(select(SystemConfig).where(SystemConfig.key == key))).scalar_one_or_none()
        return str(row.value) if row else None

    org_name = await _cfg("ropa.controller_name") or "[Organization Name]"
    dpo = await _cfg("ropa.dpo_contact") or "[DPO Contact]"

    policies = {
        "01-information-security-policy.md": (
            f"# Information Security Policy\n\n"
            f"**Organization:** {org_name}\n"
            f"**Version:** 1.0\n"
            f"**Last reviewed:** {datetime.now(timezone.utc).strftime('%Y-%m-%d')}\n\n"
            "## 1. Purpose\n"
            "This policy establishes the information security framework for AI/LLM operations governed by the AI Governance Gateway.\n\n"
            "## 2. Scope\n"
            "All systems, data, and personnel involved in the use of Large Language Model (LLM) services through the gateway.\n\n"
            "## 3. Roles and Responsibilities\n"
            "- **Gateway Admin**: Full access to all configuration, compliance, and security settings\n"
            "- **DLP Admin**: Manages Data Loss Prevention rules and policies\n"
            "- **Rate Limit Admin**: Manages rate limiting tiers and client overrides\n"
            "- **Config Viewer**: Read-only access to all configuration\n"
            "- **Approver**: Reviews and approves configuration changes\n"
            "- **User**: API access only\n\n"
            "## 4. Access Control\n"
            "- All access via SSO (Microsoft Entra ID)\n"
            "- Role-based access control (6 roles)\n"
            "- API key authentication for programmatic access\n"
            "- Four-eyes approval for sensitive configuration changes\n\n"
            "## 5. Data Protection\n"
            "- No prompt/response content stored (pass-through architecture)\n"
            f"- DLP scanning on all input/output ({settings.audit_log_retention_days}-day metadata retention)\n"
            "- Fernet encryption for sensitive configuration values\n"
            "- HMAC-SHA256 tamper-evident audit trail\n\n"
            "## 6. Incident Management\n"
            "- SIEM webhook integration for real-time alerting\n"
            "- Breach register with NIS2 24h/72h timeline tracking\n"
            "- Incident classification and escalation procedures\n\n"
            "## 7. Review\n"
            "This policy shall be reviewed at least annually.\n\n"
            f"**DPO Contact:** {dpo}\n"
        ),
        "02-ai-governance-policy.md": (
            f"# AI Governance Policy\n\n"
            f"**Organization:** {org_name}\n"
            "**Version:** 1.0\n"
            "**Applicable regulations:** EU AI Act, GDPR, NIS2, DORA\n\n"
            "## 1. Purpose\n"
            "This policy governs the use of AI/LLM services within the organization and supports its compliance work under EU regulations; the regulatory assessment itself remains the organization's own.\n\n"
            "## 2. AI System Classification\n"
            "The AI Governance Gateway is classified as **deployer infrastructure** — it is not an AI system itself but provides governance tooling for organizations deploying AI.\n\n"
            "## 3. Human Oversight (AI Act Art. 14/26)\n"
            "- **API mode**: Client applications control response delivery and implement review workflows\n"
            "- **Chat mode (playground)**: Direct delivery — NOT suitable for high-risk use cases\n"
            "- DLP automatically blocks high-risk content before delivery\n"
            "- Transparency headers (provider, model, region) in all responses\n\n"
            "## 4. Transparency (AI Act Art. 50)\n"
            "- All API responses include AI provenance metadata\n"
            "- Forced transparency for admin-configured high-risk use cases\n"
            "- Public privacy notice at /privacy-notice\n\n"
            "## 5. Data Protection\n"
            "- DPIA data-flow export with residency matrix\n"
            "- ROPA auto-generated from live configuration\n"
            "- DSAR access and erasure endpoints (GDPR Art. 15-17)\n"
            "- Provider DPA register with SCC tracking\n\n"
            "## 6. Risk Management\n"
            "- Provider concentration risk monitoring\n"
            "- Exit strategy documentation per provider (DORA Art. 28)\n"
            "- Business continuity status tracking\n\n"
            "## 7. Review\n"
            "This policy shall be reviewed at least annually or upon significant regulatory change.\n"
        ),
        "03-incident-response-plan.md": (
            f"# Incident Response Plan\n\n"
            f"**Organization:** {org_name}\n"
            "**Version:** 1.0\n"
            "**Applicable:** NIS2 Art. 23, GDPR Art. 33-34\n\n"
            "## 1. Classification\n"
            "| Level | Description | Example |\n"
            "|-------|------------|----------|\n"
            "| Critical | Service-wide outage or confirmed data breach | All providers down, PII exfiltration |\n"
            "| High | Single provider outage or DLP bypass | OpenAI unreachable, DLP rule bypassed |\n"
            "| Medium | Degraded performance or policy violation | Rate limit exhaustion, unauthorized access attempt |\n"
            "| Low | Minor issue, no user impact | Config change without approval, failed health check |\n\n"
            "## 2. Timeline (NIS2)\n"
            "| Deadline | Action |\n"
            "|----------|--------|\n"
            "| T+0h | Incident detected (automated alerting) |\n"
            "| T+24h | Early warning to NUKIB (if significant) |\n"
            "| T+72h | Full incident notification to NUKIB + UOOU (if personal data) |\n"
            "| T+720h (30d) | Final report to NUKIB |\n\n"
            "## 3. Escalation\n"
            f"- **DPO:** {dpo}\n"
            "- **NUKIB contact:** Configure in system_config (nis2.csirt_contact)\n"
            "- **UOOU:** https://www.uoou.cz/\n\n"
            "## 4. Communication\n"
            "- Internal: via admin UI breach register\n"
            "- External: via SIEM webhook to SOC/CSIRT\n"
            "- Authority: pre-filled notification templates\n\n"
            "## 5. Post-Incident\n"
            "- Root cause analysis documented in breach register\n"
            "- Corrective actions tracked via approval workflow\n"
            "- Lessons learned reviewed in next compliance review\n"
        ),
        "04-bcp-dr-plan.md": (
            f"# Business Continuity & Disaster Recovery Plan\n\n"
            f"**Organization:** {org_name}\n"
            "**Version:** 1.0\n"
            "**Applicable:** NIS2 Art. 21(c), DORA Art. 11\n\n"
            "## 1. Recovery Objectives\n"
            "- **RTO (Recovery Time Objective):** Configure in system_config (bcp.rto_hours)\n"
            "- **RPO (Recovery Point Objective):** Configure in system_config (bcp.rpo_hours)\n\n"
            "## 2. Provider Failover\n"
            "- Automatic failover enabled between equivalent models across providers\n"
            "- Provider health checked every 5 minutes (background poller)\n"
            "- 90-day uptime history tracked per provider\n\n"
            "## 3. Backup\n"
            "- Database backup: scripts/backup.sh (schedule via cron)\n"
            "- Restore procedure: scripts/restore.sh\n"
            f"- Retention: {settings.audit_log_retention_days} days\n\n"
            "## 4. Exit Strategy\n"
            "- Each provider has documented substitutability score, migration timeline, and data portability format\n"
            "- Concentration risk monitored — alert when any provider handles >70% of traffic\n\n"
            "## 5. DR Testing\n"
            "- Schedule quarterly DR drills\n"
            "- Record results in system_config (bcp.last_dr_test_at, bcp.measured_rto_seconds)\n"
            "- Review via /v1/admin/compliance/bcp-status\n"
        ),
        "05-data-classification-policy.md": (
            f"# Data Classification Policy\n\n"
            f"**Organization:** {org_name}\n"
            "**Version:** 1.0\n\n"
            "## 1. Data Categories\n\n"
            "### Processed (not stored)\n"
            "| Category | Description | DLP Action |\n"
            "|----------|------------|------------|\n"
            "| User prompts | Text sent to LLM providers | Scanned, not stored |\n"
            "| AI responses | Text returned by LLM providers | Scanned, not stored |\n\n"
            "### Stored (metadata only)\n"
            "| Category | Description | Retention |\n"
            "|----------|------------|----------|\n"
            f"| Request metadata | Timestamp, model, tokens, latency, status | {settings.audit_log_retention_days} days |\n"
            f"| User identifiers | SSO email, API client ID | {settings.audit_log_retention_days} days |\n"
            f"| DLP scan results | Pattern matches (no content) | {settings.audit_log_retention_days} days |\n"
            f"| Configuration changes | Admin actions audit trail | {settings.audit_log_retention_days} days |\n\n"
            "### Never stored\n"
            "- Prompt content\n"
            "- Response content\n"
            "- API keys (stored as bcrypt hashes only)\n\n"
            "## 2. DLP Categories\n"
            "The gateway scans for these sensitive data patterns:\n"
            "- SECRETS: API keys, private keys, tokens\n"
            "- PII: Email addresses, phone numbers, Czech rodne cislo, ICO\n"
            "- FINANCIAL: Credit card numbers, IBANs\n\n"
            "## 3. Classification Handling\n"
            "| Classification | Action |\n"
            "|---------------|--------|\n"
            "| Public | Allow through gateway |\n"
            "| Internal | Allow with audit logging |\n"
            "| Confidential | DLP WARN — log and allow |\n"
            "| Restricted | DLP BLOCK — reject before reaching provider |\n"
        ),
    }

    # Create ZIP in memory
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in policies.items():
            zf.writestr(f"governance-policies/{name}", content)
    buf.seek(0)

    date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return Response(
        content=buf.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="governance-policies-{date_str}.zip"'},
    )


@router.get("/evidence-bundle")
async def get_evidence_bundle(
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Download ZIP with all compliance evidence for auditor handoff."""
    settings = get_settings()
    buf = io.BytesIO()

    # Import sibling modules for cross-calls
    from app.api.v1.compliance.breach import list_breach_reports
    from app.api.v1.compliance.dpa import list_dpa_records
    from app.api.v1.compliance.operations import (
        get_bcp_status,
        get_concentration_risk,
        get_exit_strategies,
        verify_hash_chain,
    )
    from app.api.v1.compliance.status import get_compliance_status

    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        # 1. Compliance status snapshot
        status_data = await get_compliance_status(operator=operator, db=db)
        zf.writestr("evidence/01-compliance-status.json", json.dumps(status_data, indent=2, default=str))

        # 2. ROPA export
        ropa_data = await _build_ropa_payload(operator, db)
        zf.writestr("evidence/02-ropa-export.json", json.dumps(ropa_data, indent=2, default=str))

        # 3. DPIA export
        dpia_data = await _build_dpia_payload(operator, db)
        zf.writestr("evidence/03-dpia-export.json", json.dumps(dpia_data, indent=2, default=str))

        # 4. DPA register
        dpa_data = await list_dpa_records(operator=operator, db=db)
        zf.writestr("evidence/04-dpa-register.json", json.dumps(dpa_data, indent=2, default=str))

        # 5. Exit strategies
        exit_data = await get_exit_strategies(operator=operator, db=db)
        zf.writestr("evidence/05-exit-strategies.json", json.dumps(exit_data, indent=2, default=str))

        # 6. Concentration risk (30d)
        conc_data = await get_concentration_risk(days=30, operator=operator, db=db)
        zf.writestr("evidence/06-concentration-risk-30d.json", json.dumps(conc_data, indent=2, default=str))

        # 7. BCP status
        bcp_data = await get_bcp_status(operator=operator, db=db)
        zf.writestr("evidence/07-bcp-status.json", json.dumps(bcp_data, indent=2, default=str))

        # 8. Breach register
        breach_data = await list_breach_reports(operator=operator, db=db)
        zf.writestr("evidence/08-breach-register.json", json.dumps(breach_data, indent=2, default=str))

        # 9. Hash chain verification (first 10000)
        verify_data = await verify_hash_chain(limit=10000, operator=operator, db=db)
        zf.writestr("evidence/09-hash-chain-verification.json", json.dumps(verify_data, indent=2, default=str))

        # 10. Manifest
        manifest = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "generated_by": operator.email,
            "gateway_version": settings.app_version,
            "contents": [
                "01-compliance-status.json",
                "02-ropa-export.json",
                "03-dpia-export.json",
                "04-dpa-register.json",
                "05-exit-strategies.json",
                "06-concentration-risk-30d.json",
                "07-bcp-status.json",
                "08-breach-register.json",
                "09-hash-chain-verification.json",
            ],
        }
        zf.writestr("evidence/00-manifest.json", json.dumps(manifest, indent=2))

    buf.seek(0)
    date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return Response(
        content=buf.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="audit-evidence-{date_str}.zip"'},
    )


@router.get("/fria-export")
async def get_fria_export(
    format: str = Query(default="json", pattern="^(json|markdown)$"),
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    """Fundamental Rights Impact Assessment template (AI Act Art. 27)."""

    async def _cfg(key: str) -> str | None:
        row = (await db.execute(select(SystemConfig).where(SystemConfig.key == key))).scalar_one_or_none()
        return str(row.value) if row else None

    org_name = await _cfg("ropa.controller_name") or "Not configured"
    dpo = await _cfg("ropa.dpo_contact") or "Not configured"

    # Provider info
    providers = (await db.execute(
        select(ProviderRegistryEntry).order_by(ProviderRegistryEntry.provider_key)
    )).scalars().all()

    # DLP info
    dlp_count = (await db.execute(select(func.count()).select_from(DlpRule).where(DlpRule.enabled.is_(True)))).scalar() or 0

    data = {
        "fria_version": get_settings().app_version,
        "document_type": "FRIA Deployer Template — requires completion by deploying organization",
        "disclaimer": (
            "This template provides pre-filled data from the AI governance platform. "
            "The deploying organization must complete the assessment based on their specific "
            "use case, context, and affected persons. This is NOT a completed FRIA."
        ),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generated_by": operator.email,
        "organization": org_name,
        "dpo_contact": dpo,
        "ai_system_description": {
            "name": "AI Governance Gateway",
            "classification": (
                "The gateway is deployer infrastructure — it routes requests to LLM providers "
                "with governance controls (DLP, audit, rate limiting). It is not an AI system itself. "
                "Under EU AI Act Art. 27, a FRIA is required for deployers of HIGH-RISK AI systems. "
                "Whether the downstream use constitutes a high-risk AI system depends on the deployer's "
                "specific use case (e.g., HR screening, credit scoring, law enforcement)."
            ),
            "purpose": "Governed access to LLM providers with DLP, audit, rate limiting, and compliance tooling",
            "providers": [{"name": p.display_name, "type": p.provider_type, "region": p.data_region} for p in providers],
        },
        "fundamental_rights_assessment": {
            "right_to_privacy": {
                "risk": "low (gateway level) — [Deployer must assess for their specific use case]",
                "mitigation": "API mode: no content stored (pass-through). Playground mode: conversations stored with configurable retention. DSAR access and erasure cover both metadata and conversation content.",
                "controls": [f"{dlp_count} active DLP rules", "DSAR access + erasure", "Automated retention purge"],
            },
            "right_to_non_discrimination": {
                "risk": "low (gateway level) — [Deployer must assess for their specific use case]",
                "mitigation": "Gateway does not make decisions — it proxies LLM responses. Discrimination risk is in the downstream application's use of AI output, not in the gateway.",
                "controls": ["Audit trail of all requests", "Transparency headers expose model/provider"],
            },
            "right_to_explanation": {
                "risk": "low (gateway level) — [Deployer must assess for their specific use case]",
                "mitigation": "Transparency metadata (provider, model, region) included in API responses. Users know they interact with AI.",
                "controls": ["X-AI-Provider/Model/Region headers", "Forced transparency for high-risk use cases"],
            },
            "right_to_human_oversight": {
                "risk": "low (gateway level) — [Deployer must assess for their specific use case]",
                "mitigation": "Gateway provides tooling (DLP auto-block, approval workflow, transparency). Per-output human review is deployer responsibility.",
                "controls": ["DLP blocking", "Approval workflow", "Playground disclaimer for high-risk"],
            },
            "right_to_data_protection": {
                "risk": "low (gateway level) — [Deployer must assess for their specific use case]",
                "mitigation": "GDPR compliance tooling: ROPA, DPIA, DSAR, DPA register, breach register. API mode: pass-through with no content storage. Playground mode: conversations stored with retention and DSAR coverage.",
                "controls": ["ROPA export", "DPIA export", "Breach register", "Hash chain audit integrity"],
            },
        },
        "overall_risk_level": "[TO BE DETERMINED by deploying organization based on specific use case]",
        "conclusion": (
            "The AI Governance Gateway provides governance infrastructure. The actual fundamental rights "
            "impact depends on HOW the deploying organization uses LLM outputs. This assessment "
            "must be completed by the deployer's DPO/compliance team for each high-risk use case."
        ),
    }

    if format == "markdown":
        md = "# Fundamental Rights Impact Assessment — Deployer Template\n\n"
        md += f"> {data['disclaimer']}\n\n"
        md += f"**Organization:** {org_name}\n**Generated:** {data['generated_at']}\n**DPO:** {dpo}\n\n"
        md += f"## AI System\n\n{data['ai_system_description']['purpose']}\n\n"  # type: ignore[index]
        md += "## Rights Assessment\n\n| Right | Risk | Mitigation |\n|-------|------|------------|\n"
        for right, info in data["fundamental_rights_assessment"].items():  # type: ignore[attr-defined]
            md += f"| {right.replace('_', ' ').title()} | {info['risk']} | {info['mitigation'][:100]}... |\n"
        md += f"\n## Conclusion\n\n{data['conclusion']}\n"

        date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        return Response(content=md, media_type="text/markdown",
                       headers={"Content-Disposition": f'attachment; filename="fria-{date_str}.md"'})

    return data


@router.get("/soa")
async def get_statement_of_applicability(
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    """ISO 27001:2022 Statement of Applicability — Annex A control mapping."""
    # Typ je potreba napsat: z literalu by se odvodil `dict[str, str]`, ale
    # mereni dopisuje strukturovane `measurement`.
    controls: list[dict[str, object]] = [
        {"id": "A.5.1", "name": "Policies for information security", "status": "implemented", "implementation": "Governance policy bundle, security config store, approval workflow"},
        {"id": "A.5.9", "name": "Inventory of information assets", "status": "implemented", "implementation": "Provider registry with data residency metadata"},
        {"id": "A.5.10", "name": "Acceptable use", "status": "implemented", "implementation": "DLP policies (19 patterns), rate limiting tiers"},
        {"id": "A.5.15", "name": "Access control", "status": "implemented", "implementation": "RBAC (6 roles), SSO (Entra ID), API key auth"},
        {"id": "A.5.16", "name": "Identity management", "status": "implemented", "implementation": "SSO-based identity, no local passwords"},
        {"id": "A.5.19", "name": "Supplier relationships", "status": "implemented", "implementation": "DPA register, provider registry, exit strategies"},
        {"id": "A.5.23", "name": "Cloud services security", "status": "implemented", "implementation": "Provider registry, concentration risk monitoring, SCC tracking"},
        {"id": "A.5.24", "name": "Incident management planning", "status": "implemented", "implementation": "NIS2 playbook, breach register, SIEM webhooks"},
        {"id": "A.5.25", "name": "Assessment of security events", "status": "implemented", "implementation": "Custom alert rules, threshold monitoring, anomaly detection"},
        {"id": "A.5.26", "name": "Response to incidents", "status": "implemented", "implementation": "Breach register with lifecycle tracking, UOOU/NUKIB notification templates"},
        {"id": "A.5.30", "name": "ICT readiness for business continuity", "status": "implemented", "implementation": "BCP status endpoint, provider failover, DR test script"},
        {"id": "A.5.34", "name": "Privacy protection", "status": "implemented", "implementation": "DPIA, ROPA, DSAR, DLP, privacy notice, FRIA"},
        {"id": "A.8.1", "name": "User endpoint devices", "status": "not_applicable", "implementation": "API-only gateway, no endpoint management"},
        {"id": "A.8.3", "name": "Information access restriction", "status": "implemented", "implementation": "Role-based endpoint guards, CSRF middleware"},
        {"id": "A.8.5", "name": "Secure authentication", "status": "implemented", "implementation": "JWT JWKS verification, SSO, issuer validation"},
        {"id": "A.8.8", "name": "Management of technical vulnerabilities", "status": "implemented", "implementation": "Trivy scanning, Bandit SAST, pip-audit, SBOM generation"},
        {"id": "A.8.9", "name": "Configuration management", "status": "implemented", "implementation": "Fernet-encrypted config, approval workflow, key rotation"},
        {"id": "A.8.10", "name": "Information deletion", "status": "implemented", "implementation": "Automated retention purge, DSAR erasure with confirm flow"},
        {"id": "A.8.15", "name": "Logging", "status": "implemented", "implementation": "HMAC-SHA256 hash chain audit trail, admin read audit"},
        {"id": "A.8.16", "name": "Monitoring", "status": "implemented", "implementation": "Health poller (5-min), anomaly detection, threshold alerts"},
        {"id": "A.8.20", "name": "Network security", "status": "implemented", "implementation": "Docker 3-network segmentation, security headers (CSP, HSTS)"},
        {"id": "A.8.24", "name": "Use of cryptography", "status": "implemented", "implementation": "Fernet AES encryption, HMAC-SHA256, TLS, key rotation endpoint"},
        {"id": "A.8.25", "name": "Secure development lifecycle", "status": "implemented", "implementation": "CI: ruff, mypy, bandit, pip-audit, Trivy, pytest, CI gate on deploy"},
        {"id": "A.8.32", "name": "Change management", "status": "implemented", "implementation": "Four-eyes approval workflow, config change audit trail"},
    ]

    # Stav se MERI, kde to lze. Drive bylo 23 z 24 kontrol `implemented` natvrdo
    # ve zdrojaku a nekolik z nich bylo v rozporu s tim, co o systemu rika mereni
    # (tamper evidence nefungovala, CI nemohlo selhat, alerting nemel kanal ani
    # prahova pravidla, o DR testu neexistoval doklad).
    from app.compliance.control_evidence import BASIS_CODE_ASSERTED, measure_control

    contradictions = []
    for control in controls:
        declared = control["status"]
        state = await measure_control(str(control["id"]), db)
        if state is None:
            # Merit nelze. Vykazuje se jako "napsane v kodu", ne jako dolozene.
            control["basis"] = BASIS_CODE_ASSERTED
            control["evidence"] = "asserted by implementation; not measured at runtime"
            continue

        control["basis"] = state.basis
        control["evidence"] = state.evidence
        control["declared_status"] = declared
        control["status"] = state.status
        if state.details:
            control["measurement"] = state.details
        if state.contradiction:
            control["contradiction"] = state.contradiction
            contradictions.append({
                "id": control["id"],
                "name": control["name"],
                "declared": declared,
                "measured": state.status,
                "why": state.contradiction,
                "evidence": state.evidence,
            })

    implemented = sum(1 for c in controls if c["status"] == "implemented")
    na = sum(1 for c in controls if c["status"] == "not_applicable")
    measured = sum(1 for c in controls if c.get("basis") == "measured")
    by_status: dict[str, int] = {}
    for c in controls:
        status = str(c["status"])
        by_status[status] = by_status.get(status, 0) + 1

    return {
        "title": "Product Security Control Mapping (ISO 27001:2022 Annex A)",
        "standard": "ISO 27001:2022",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generated_by": operator.email,
        "scope": "AI Governance Gateway — AI governance layer",
        "note": (
            "This maps the gateway's security features to relevant ISO 27001:2022 Annex A controls. "
            "This is NOT a Statement of Applicability — an SoA must be prepared by the deploying "
            "organization's ISMS covering all 93 controls."
        ),
        "disclaimer": (
            "A Statement of Applicability certifies an organization's ISMS, not a product. "
            "This mapping shows which Annex A controls the gateway contributes to."
        ),
        "controls": controls,
        "summary": {
            "total": len(controls),
            "implemented": implemented,
            "not_applicable": na,
            "planned": len(controls) - implemented - na,
            "by_status": by_status,
            # Kolik kontrol je dolozeno merenim a kolik jen tim, ze je kod napsany.
            # Ten rozdil se drive slucoval a cely vykaz tim vypadal zmerene.
            "measured": measured,
            "code_asserted": len(controls) - measured,
        },
        # Rozpor mezi deklaraci a merenim se vykazuje jako rozpor, ne se prepise.
        "contradictions": contradictions,
    }


@router.get("/sbom")
async def get_sbom(
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
):
    """Serve the latest SBOM (Software Bill of Materials) if available."""
    packages = []
    for dist in importlib.metadata.distributions():
        meta = dist.metadata
        packages.append({
            "name": meta["Name"],
            "version": meta["Version"],
            "license": meta.get("License", "unknown"),
        })

    packages.sort(key=lambda p: p["name"].lower())

    return {
        "format": "simplified-sbom",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "package_count": len(packages),
        "packages": packages,
    }
