"""
Seed script to populate compliance dashboards with realistic demo data.

Usage:
    python scripts/seed_compliance_demo.py

Requires DATABASE_URL environment variable (or .env file).
"""
import asyncio
import hashlib
import hmac
import os
import sys
import uuid
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Load .env if python-dotenv available
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


async def seed():
    from sqlalchemy import func as sa_func
    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    from app.admin_config.models import (
        ConfigChangeLog,
        DlpHitEvent,
        ProviderRegistryEntry,
    )
    from app.audit.models import AuditRecord
    from app.compliance.breach_models import BreachReport
    from app.compliance.dpa_models import DpaRecord
    from app.compliance.purpose_models import ProcessingPurpose

    database_url = os.environ.get("DATABASE_URL")
    if not database_url:
        print("ERROR: DATABASE_URL required", file=sys.stderr)
        sys.exit(1)

    hmac_key = os.environ.get("AUDIT_HMAC_KEY", "")
    engine = create_async_engine(database_url)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    now = datetime.now(timezone.utc)

    async with factory() as session:
        # --- Check what already exists ---
        audit_count = (await session.execute(select(sa_func.count(AuditRecord.id)))).scalar()
        if audit_count and audit_count > 5:
            print(f"⚠  Already {audit_count} audit records — skipping seed to avoid duplicates.")
            print("   To re-seed, truncate tables first.")
            await engine.dispose()
            return

        # --- 1. Provider Registry (needed for DPA FK) ---
        providers_data = [
            {
                "provider_key": "openai",
                "display_name": "OpenAI (GPT-4o)",
                "provider_type": "cloud",
                "data_region": "US",
                "hosting_entity": "OpenAI, Inc.",
                "data_processing_location": "US (Azure West/East)",
                "compliance_certs": ["SOC2", "ISO27001"],
                "sla_url": "https://openai.com/policies/service-terms",
                "substitutability_score": 8,
                "migration_timeline_days": 14,
                "data_portability_format": "JSON (OpenAI-compatible)",
            },
            {
                "provider_key": "anthropic",
                "display_name": "Anthropic (Claude)",
                "provider_type": "cloud",
                "data_region": "US",
                "hosting_entity": "Anthropic, PBC",
                "data_processing_location": "US (GCP/AWS)",
                "compliance_certs": ["SOC2"],
                "sla_url": "https://www.anthropic.com/terms",
                "substitutability_score": 8,
                "migration_timeline_days": 7,
                "data_portability_format": "JSON (Messages API)",
            },
            {
                "provider_key": "ollama_local",
                "display_name": "Ollama (local Llama 3)",
                "provider_type": "local",
                "data_region": "EU",
                "hosting_entity": "Self-hosted (on-premise)",
                "data_processing_location": "CZ (local datacenter)",
                "compliance_certs": [],
                "substitutability_score": 6,
                "migration_timeline_days": 1,
                "data_portability_format": "GGUF model files",
            },
        ]

        for p in providers_data:
            existing = (await session.execute(
                select(ProviderRegistryEntry).where(ProviderRegistryEntry.provider_key == p["provider_key"])
            )).scalar_one_or_none()
            if not existing:
                session.add(ProviderRegistryEntry(**p))
        await session.flush()

        # --- 2. DPA Records ---
        dpas = [
            {
                "provider_key": "openai",
                "dpa_signed_date": date(2025, 3, 15),
                "dpa_document_url": "https://openai.com/policies/data-processing-addendum",
                "scc_required": True,
                "scc_status": "signed",
                "review_due_date": date(2026, 3, 15),
            },
            {
                "provider_key": "anthropic",
                "dpa_signed_date": date(2025, 6, 1),
                "dpa_document_url": "https://www.anthropic.com/legal/data-processing-addendum",
                "scc_required": True,
                "scc_status": "signed",
                "review_due_date": date(2026, 6, 1),
            },
            {
                "provider_key": "ollama_local",
                "dpa_signed_date": None,
                "scc_required": False,
                "scc_status": None,
                "review_due_date": None,
            },
        ]
        for d in dpas:
            existing = (await session.execute(
                select(DpaRecord).where(DpaRecord.provider_key == d["provider_key"])
            )).scalar_one_or_none()
            if not existing:
                session.add(DpaRecord(**d))

        # --- 3. Processing Purposes (GDPR Art. 30 RoPA) ---
        purposes = [
            {
                "purpose": "AI model inference — internal productivity tools",
                "description": "Processing employee prompts through LLM providers for code assistance, summarisation, and translation.",
                "lawful_basis": "legitimate_interest",
                "data_categories": ["employee_prompts", "usage_metadata"],
                "retention_days": 90,
            },
            {
                "purpose": "Security scanning of LLM inputs/outputs",
                "description": "DLP and prompt-injection detection to prevent data leakage and abuse.",
                "lawful_basis": "legitimate_interest",
                "data_categories": ["prompt_content", "security_events"],
                "retention_days": 365,
            },
            {
                "purpose": "Usage metering and billing",
                "description": "Token counting and cost attribution per client application.",
                "lawful_basis": "contract",
                "data_categories": ["usage_metadata", "client_identifiers"],
                "retention_days": 730,
            },
            {
                "purpose": "Regulatory audit trail",
                "description": "Tamper-evident logging of all API requests for compliance (ISO 27001 A.8.15, GDPR Art. 30).",
                "lawful_basis": "legal_obligation",
                "data_categories": ["request_metadata", "security_events"],
                "retention_days": 1825,
            },
        ]
        for p in purposes:
            existing = (await session.execute(
                select(ProcessingPurpose).where(ProcessingPurpose.purpose == p["purpose"])
            )).scalar_one_or_none()
            if not existing:
                session.add(ProcessingPurpose(**p))

        # --- 4. Breach Reports ---
        breaches = [
            {
                "title": "DLP bypass — credit card number in prompt",
                "description": "User included a full credit card number in a prompt that bypassed regex-based DLP rule due to spaces between digit groups. Detected in post-hoc audit review.",
                "severity": "medium",
                "status": "resolved",
                "detected_at": now - timedelta(days=12),
                "assessed_at": now - timedelta(days=12, hours=-2),
                "reported_72h_at": now - timedelta(days=10),
                "resolved_at": now - timedelta(days=8),
                "affected_subjects_count": 1,
                "data_categories": ["financial_data"],
                "cross_border_impact": True,
                "reported_by": "security-team@company.cz",
            },
            {
                "title": "Test: NIS2 notification drill",
                "description": "Scheduled drill to verify breach notification pipeline reaches NÚKIB contact within 24h.",
                "severity": "low",
                "status": "closed",
                "detected_at": now - timedelta(days=30),
                "assessed_at": now - timedelta(days=30, hours=-1),
                "reported_24h_at": now - timedelta(days=29),
                "resolved_at": now - timedelta(days=29),
                "affected_subjects_count": 0,
                "data_categories": [],
                "cross_border_impact": False,
                "reported_by": "ciso@company.cz",
            },
        ]
        for b in breaches:
            session.add(BreachReport(**b))

        # --- 5. Audit Records (simulated API traffic) ---
        # Get a client_id if one exists
        from app.auth.models import Client
        client_row = (await session.execute(select(Client).limit(1))).scalar_one_or_none()
        client_id = client_row.id if client_row else None
        key_prefix = client_row.key_prefix if client_row else "gw-demo"

        models_and_providers = [
            ("gpt-4o", "openai"),
            ("gpt-4o-mini", "openai"),
            ("claude-sonnet-4-20250514", "anthropic"),
            ("llama3:8b", "ollama"),
        ]

        prev_hash = "0" * 64
        audit_records = []

        for i in range(20):
            model, provider = models_and_providers[i % len(models_and_providers)]
            ts = now - timedelta(hours=20 - i, minutes=i * 3)
            record_id = uuid.uuid4()
            request_id = str(uuid.uuid4())

            # Vary token counts realistically
            prompt_tokens = 150 + (i * 37) % 800
            completion_tokens = 50 + (i * 23) % 400
            latency = 200 + (i * 47) % 2000

            # A few with security events
            risk_level = None
            sec_action = None
            sec_patterns = None
            if i == 7:
                risk_level = "high"
                sec_action = "block"
                sec_patterns = ["prompt_injection_v2"]
            elif i == 13:
                risk_level = "medium"
                sec_action = "alert"
                sec_patterns = ["pii_email_pattern"]

            # Determine status
            status = "success"
            http_status = 200
            if i == 7:
                status = "blocked_security"
                http_status = 403
            elif i == 15:
                status = "error"
                http_status = 502

            region = "US" if provider in ("openai", "anthropic") else "EU"

            # Build HMAC chain — must match production canonical format
            # from app/audit/service.py line 84:
            # canonical = f"{record.id}|{record.timestamp}|{record.client_id}|{record.status}|{prev_hash}"
            record_hash = None
            if hmac_key:
                canonical = f"{record_id}|{ts}|{client_id}|{status}|{prev_hash}"
                record_hash = hmac.new(
                    hmac_key.encode(), canonical.encode(), hashlib.sha256
                ).hexdigest()

            rec = AuditRecord(
                id=record_id,
                request_id=request_id,
                client_id=client_id,
                key_prefix=key_prefix,
                model_requested=model,
                provider_used=provider,
                status=status,
                http_status=http_status,
                prompt_tokens=prompt_tokens if status == "success" else None,
                completion_tokens=completion_tokens if status == "success" else None,
                total_tokens=(prompt_tokens + completion_tokens) if status == "success" else None,
                latency_ms=latency,
                timestamp=ts,
                security_risk_level=risk_level,
                security_action=sec_action,
                security_pattern_ids=sec_patterns,
                data_region=region,
                user_email=f"user{(i % 3) + 1}@company.cz",
                record_hash=record_hash,
                prev_hash=prev_hash if hmac_key else None,
            )
            audit_records.append(rec)
            if record_hash:
                prev_hash = record_hash

        for r in audit_records:
            session.add(r)

        # --- 6. DLP Hit Events ---
        dlp_hits = [
            {
                "rule_name": "Czech Birth Number (Rodné číslo)",
                "category": "pii",
                "severity": "high",
                "direction": "input",
                "provider_type": "openai",
                "request_id": audit_records[3].request_id,
                "created_at": audit_records[3].timestamp,
            },
            {
                "rule_name": "Email Address Pattern",
                "category": "pii",
                "severity": "medium",
                "direction": "input",
                "provider_type": "anthropic",
                "request_id": audit_records[13].request_id,
                "created_at": audit_records[13].timestamp,
            },
            {
                "rule_name": "Credit Card Number",
                "category": "financial",
                "severity": "critical",
                "direction": "input",
                "provider_type": "openai",
                "request_id": audit_records[9].request_id,
                "created_at": audit_records[9].timestamp,
            },
            {
                "rule_name": "API Key / Secret Pattern",
                "category": "credentials",
                "severity": "critical",
                "direction": "output",
                "provider_type": "openai",
                "request_id": audit_records[16].request_id,
                "created_at": audit_records[16].timestamp,
            },
            {
                "rule_name": "Czech Birth Number (Rodné číslo)",
                "category": "pii",
                "severity": "high",
                "direction": "input",
                "provider_type": "anthropic",
                "request_id": audit_records[18].request_id,
                "created_at": audit_records[18].timestamp,
            },
        ]
        for h in dlp_hits:
            session.add(DlpHitEvent(**h))

        # --- 7. Config Change Log (governance trail) ---
        config_changes = [
            {
                "entity_type": "DlpRule",
                "entity_id": uuid.uuid4(),
                "action": "create",
                "admin_user_id": "admin@company.cz",
                "changes": {"name": "Credit Card Number", "severity": "critical", "enabled": True},
                "reason": "Initial DLP ruleset deployment",
                "created_at": now - timedelta(days=14),
            },
            {
                "entity_type": "SystemConfig",
                "entity_id": uuid.uuid4(),
                "action": "update",
                "admin_user_id": "ciso@company.cz",
                "changes": {"key": "security.block_threshold", "old": 0.7, "new": 0.85},
                "reason": "Reduce false positives after initial tuning period",
                "created_at": now - timedelta(days=7),
            },
            {
                "entity_type": "ProviderRegistryEntry",
                "entity_id": uuid.uuid4(),
                "action": "create",
                "admin_user_id": "admin@company.cz",
                "changes": {"provider_key": "ollama_local", "data_region": "EU"},
                "reason": "Added local Ollama provider for EU data residency option",
                "created_at": now - timedelta(days=5),
            },
            {
                "entity_type": "ApprovalPolicy",
                "entity_id": uuid.uuid4(),
                "action": "update",
                "admin_user_id": "ciso@company.cz",
                "changes": {"entity_type": "DlpRule", "enabled": {"old": False, "new": True}},
                "reason": "Enable four-eyes approval for DLP rule changes per ISO 27001 A.8.32",
                "created_at": now - timedelta(days=3),
            },
        ]
        for c in config_changes:
            session.add(ConfigChangeLog(**c))

        # --- Commit all ---
        await session.commit()
        print("✓ Compliance demo data seeded successfully:")
        print(f"  • {len(providers_data)} provider registry entries")
        print(f"  • {len(dpas)} DPA records")
        print(f"  • {len(purposes)} processing purposes")
        print(f"  • {len(breaches)} breach reports")
        print(f"  • {len(audit_records)} audit records (with HMAC chain)")
        print(f"  • {len(dlp_hits)} DLP hit events")
        print(f"  • {len(config_changes)} config change log entries")

    await engine.dispose()


if __name__ == "__main__":
    asyncio.run(seed())
