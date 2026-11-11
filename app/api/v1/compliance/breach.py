"""Breach Register — CRUD + notification templates (GDPR Art. 33-34, NIS2 Art. 23)."""

import logging
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Path, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.models import SystemConfig
from app.auth.sso import SSOUser, require_role
from app.compliance.breach_models import BreachReport
from app.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/compliance", tags=["admin-compliance"])


class BreachReportCreate(BaseModel):
    title: str = Field(..., max_length=200)
    description: str | None = None
    severity: str = Field(..., pattern="^(critical|high|medium|low)$")
    detected_at: datetime
    affected_subjects_count: int | None = None
    data_categories: list[str] | None = Field(None, max_length=50)
    cross_border_impact: bool = False
    reported_by: str | None = Field(None, max_length=255)


class BreachReportUpdate(BaseModel):
    title: str | None = Field(None, max_length=200)
    description: str | None = None
    severity: str | None = Field(None, pattern="^(critical|high|medium|low)$")
    status: str | None = Field(
        None,
        pattern="^(detected|assessed|reported_24h|reported_72h|resolved|closed)$",
    )
    assessed_at: datetime | None = None
    reported_24h_at: datetime | None = None
    reported_72h_at: datetime | None = None
    resolved_at: datetime | None = None
    affected_subjects_count: int | None = None
    data_categories: list[str] | None = None
    cross_border_impact: bool | None = None
    authority_reference: str | None = Field(None, max_length=100)
    reported_by: str | None = Field(None, max_length=255)


@router.get("/breach-register")
async def list_breach_reports(
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """List all breach reports (GDPR Art. 33-34, NIS2 Art. 23)."""
    rows = (
        await db.execute(
            select(BreachReport).order_by(BreachReport.detected_at.desc())
        )
    ).scalars().all()

    items = []
    for r in rows:
        items.append({
            "id": str(r.id),
            "title": r.title,
            "description": r.description,
            "severity": r.severity,
            "status": r.status,
            "detected_at": r.detected_at.isoformat() if r.detected_at else None,
            "assessed_at": r.assessed_at.isoformat() if r.assessed_at else None,
            "reported_24h_at": r.reported_24h_at.isoformat() if r.reported_24h_at else None,
            "reported_72h_at": r.reported_72h_at.isoformat() if r.reported_72h_at else None,
            "resolved_at": r.resolved_at.isoformat() if r.resolved_at else None,
            "affected_subjects_count": r.affected_subjects_count,
            "data_categories": r.data_categories,
            "cross_border_impact": r.cross_border_impact,
            "authority_reference": r.authority_reference,
            "reported_by": r.reported_by,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        })
    return {"items": items}


@router.post("/breach-register", status_code=201)
async def create_breach_report(
    body: BreachReportCreate,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Create a new breach report."""
    record = BreachReport(
        title=body.title,
        description=body.description,
        severity=body.severity,
        detected_at=body.detected_at,
        affected_subjects_count=body.affected_subjects_count,
        data_categories=body.data_categories,
        cross_border_impact=body.cross_border_impact,
        reported_by=body.reported_by,
    )
    db.add(record)
    await db.commit()
    await db.refresh(record)
    logger.info(
        "Breach report created",
        extra={
            "breach_id": str(record.id),
            "title": record.title,
            "severity": record.severity,
            "admin": operator.email,
        },
    )
    return {"id": str(record.id), "title": record.title, "severity": record.severity}


@router.patch("/breach-register/{report_id}")
async def update_breach_report(
    body: BreachReportUpdate,
    report_id: uuid.UUID = Path(...),
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Update a breach report (status, timeline, details)."""
    record = await db.get(BreachReport, report_id)
    if not record:
        raise HTTPException(status_code=404, detail="Breach report not found")

    update_data = body.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(record, field, value)
    await db.commit()
    await db.refresh(record)
    logger.info(
        "Breach report updated",
        extra={
            "breach_id": str(record.id),
            "fields": list(update_data.keys()),
            "admin": operator.email,
        },
    )
    return {"id": str(record.id), "updated_fields": list(update_data.keys())}


@router.get("/breach/{report_id}/notification")
async def get_breach_notification(
    report_id: uuid.UUID = Path(...),
    authority: str = Query(default="uoou", pattern="^(uoou|nukib)$"),
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Generate pre-filled breach notification for Czech authorities."""
    report = await db.get(BreachReport, report_id)
    if not report:
        raise HTTPException(status_code=404, detail="Breach report not found")

    async def _cfg(key: str) -> str | None:
        row = (await db.execute(select(SystemConfig).where(SystemConfig.key == key))).scalar_one_or_none()
        return str(row.value) if row else None

    org_name = await _cfg("ropa.controller_name") or "[Organization Name]"
    dpo = await _cfg("ropa.dpo_contact") or "[DPO Contact]"

    if authority == "uoou":
        # GDPR Art. 33 notification to UOOU
        notification = {
            "authority": "ÚOOÚ (Úřad pro ochranu osobních údajů)",
            "regulation": "GDPR Article 33",
            "deadline": "72 hours from awareness of breach (GDPR Art. 33(1))",
            "controller": org_name,
            "dpo_contact": dpo,
            "incident": {
                "title": report.title,
                "description": report.description,
                "severity": report.severity,
                "detected_at": report.detected_at.isoformat() if report.detected_at else None,
                "notification_deadline": (report.detected_at + timedelta(hours=72)).isoformat() if report.detected_at else None,
            },
            "nature_of_breach": {
                "categories_affected": report.data_categories or [],
                "approximate_subjects": report.affected_subjects_count,
                "cross_border": report.cross_border_impact,
            },
            "likely_consequences": "[Describe likely consequences for data subjects]",
            "measures_taken": [
                "Incident detected via automated monitoring",
                "Breach documented in internal register",
                "[Describe DLP/security controls status at time of incident]",
                "[Describe measures taken to contain the breach]",
                "[Describe measures to mitigate impact on data subjects]",
            ],
            "measures_planned": "[Describe additional measures to mitigate impact]",
            "data_subjects_informed": False,
            "data_subjects_information_plan": "[Describe plan to inform data subjects if required under Art. 34]",
        }
    else:
        # NIS2 notification to NUKIB
        notification = {
            "authority": "NÚKIB (Národní úřad pro kybernetickou a informační bezpečnost)",
            "regulation": "NIS2 / Zakon o kyberneticke bezpecnosti",
            "deadlines": {
                "initial_report": "24h from detection (Prvotní hlášení)",
                "update_report": "72h from detection (Doplnění informací)",
                "final_report": "After resolution (Závěrečná zpráva)",
                "ongoing_status": "Every 30d if unresolved",
                "reference": "Zákon č. 264/2025 Sb., vyhl. 408-410/2025 Sb.",
            },
            "reported_by": org_name,
            "contact": dpo,
            "incident": {
                "title": report.title,
                "description": report.description,
                "severity": report.severity,
                "detected_at": report.detected_at.isoformat() if report.detected_at else None,
                "cross_border_impact": report.cross_border_impact,
            },
            "impact_assessment": {
                "affected_services": "AI Governance Gateway — governed LLM access",
                "affected_subjects": report.affected_subjects_count,
                "data_categories": report.data_categories or [],
            },
            "initial_assessment": "[Describe initial technical assessment]",
            "containment_measures": [
                "Automated alerting triggered",
                "Incident logged in breach register",
                "[Describe technical containment measures taken]",
                "[Describe status of affected services]",
            ],
        }

    # Return as markdown
    md = f"# Breach Notification — {notification['authority']}\n\n"
    md += f"**Regulation:** {notification.get('regulation', '')}\n"
    md += f"**Organization:** {org_name}\n"
    md += f"**DPO:** {dpo}\n"
    md += f"**Incident:** {report.title}\n"
    md += f"**Severity:** {report.severity}\n"
    md += f"**Detected:** {report.detected_at.isoformat() if report.detected_at else '—'}\n\n"

    if authority == "uoou":
        md += f"## Nature of Breach\n- Categories: {', '.join(report.data_categories or ['—'])}\n"
        md += f"- Approximate subjects: {report.affected_subjects_count or 'Unknown'}\n"
        md += f"- Cross-border: {'Yes' if report.cross_border_impact else 'No'}\n\n"
        md += "## Measures Taken\n" + "\n".join(f"- {m}" for m in notification["measures_taken"]) + "\n"  # type: ignore[attr-defined]
    else:
        md += f"## Impact\n- Services: AI Governance Gateway\n- Subjects: {report.affected_subjects_count or 'Unknown'}\n"
        md += f"- Cross-border: {'Yes' if report.cross_border_impact else 'No'}\n\n"
        md += "## Containment\n" + "\n".join(f"- {m}" for m in notification["containment_measures"]) + "\n"  # type: ignore[attr-defined]

    date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return Response(
        content=md,
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="breach-notification-{authority}-{date_str}.md"'},
    )
