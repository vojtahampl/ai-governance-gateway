"""
DLP policy engine — provider-aware, unified action model.

Supported actions:
  ALLOW  — no sensitive data detected, request forwarded as-is
  WARN   — potentially sensitive data; user is notified, request forwarded
  BLOCK  — restricted data detected; request is dropped, not forwarded

Cloud policy (Anthropic, OpenAI and other external providers):
  SECRETS               → BLOCK
  FINANCIAL             → BLOCK
  SENSITIVE_NATIONAL_ID → BLOCK
  PII                   → WARN
  INTERNAL              → WARN

Local policy (on-premise / self-hosted inference):
  SECRETS               → BLOCK   (security minimum, provider-agnostic)
  FINANCIAL             → BLOCK   (security minimum, provider-agnostic)
  SENSITIVE_NATIONAL_ID → WARN
  PII                   → WARN
  INTERNAL              → WARN

Message codes (for frontend i18n / UX mapping):
  DLP_ALLOW              — clean, no action
  DLP_WARN               — warning, single or multi-category
  DLP_BLOCK              — blocked, single source
  DLP_BLOCK_MULTIPLE     — blocked, multiple categories detected
  DLP_BLOCK_FILE         — blocked, finding came from uploaded file
"""
from dataclasses import dataclass, field

from .detector import Finding, ScanResult

# Provider type constants
PROVIDER_CLOUD = "cloud"
PROVIDER_LOCAL = "local"

# Per-provider block sets
_CLOUD_BLOCK: frozenset[str] = frozenset({"SECRETS", "FINANCIAL", "SENSITIVE_NATIONAL_ID"})
_LOCAL_BLOCK:  frozenset[str] = frozenset({"SECRETS", "FINANCIAL"})

_BLOCK_BY_PROVIDER: dict[str, frozenset[str]] = {
    PROVIDER_CLOUD: _CLOUD_BLOCK,
    PROVIDER_LOCAL: _LOCAL_BLOCK,
}

# Message codes
DLP_ALLOW          = "DLP_ALLOW"
DLP_WARN           = "DLP_WARN"
DLP_BLOCK          = "DLP_BLOCK"
DLP_BLOCK_MULTIPLE = "DLP_BLOCK_MULTIPLE"
DLP_BLOCK_FILE     = "DLP_BLOCK_FILE"


@dataclass
class DlpVerdict:
    action: str               # ALLOW | WARN | BLOCK
    categories: list[str]
    message_code: str         # DLP_ALLOW | DLP_WARN | DLP_BLOCK | DLP_BLOCK_MULTIPLE | DLP_BLOCK_FILE
    source: str               # prompt | file | multiple
    details: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "action": self.action,
            "categories": self.categories,
            "message_code": self.message_code,
            "source": self.source,
            "details": self.details,
        }


def _compute_source(results: list[ScanResult]) -> str:
    """Derive whether findings came from prompt, file, or multiple sources."""
    dirty = [r.location for r in results if not r.is_clean]
    if not dirty:
        return "prompt"
    has_prompt = any(loc == "prompt" for loc in dirty)
    has_file   = any(loc != "prompt" for loc in dirty)
    if has_prompt and has_file:
        return "multiple"
    return "file" if has_file else "prompt"


async def _load_policy_overrides_from_db(db) -> list | None:
    """Load DLP policy overrides from DB. Returns None if empty (use hardcoded defaults)."""
    from sqlalchemy import select

    from app.admin_config.models import DlpPolicyOverride

    result = await db.execute(
        select(DlpPolicyOverride).where(DlpPolicyOverride.tenant_id.is_(None))
    )
    rows = result.scalars().all()
    return rows if rows else None


async def evaluate_async(
    results: list[ScanResult], provider_type: str = PROVIDER_CLOUD, *, db,
) -> DlpVerdict:
    """DB-backed policy evaluation with ConfigStore caching and env fallback."""
    from app.admin_config.config_store import get_config_store

    store = get_config_store()
    overrides = await store.get(
        "dlp_policy_overrides",
        lambda: _load_policy_overrides_from_db(db),
    )

    if overrides:
        block_set = frozenset(
            o.category for o in overrides
            if o.provider_type == provider_type and o.action == "BLOCK"
        )
    else:
        block_set = _BLOCK_BY_PROVIDER.get(provider_type, _CLOUD_BLOCK)

    all_findings: list[Finding] = []
    for r in results:
        all_findings.extend(r.findings)

    source = _compute_source(results)

    if not all_findings:
        return DlpVerdict(
            action="ALLOW", categories=[], message_code=DLP_ALLOW, source=source,
        )

    categories = sorted({f.category for f in all_findings})
    blocked = [c for c in categories if c in block_set]
    match_count = len(all_findings)

    if blocked:
        if source == "file" and len(categories) == 1:
            code = DLP_BLOCK_FILE
        elif len(categories) > 1:
            code = DLP_BLOCK_MULTIPLE
        else:
            code = DLP_BLOCK

        return DlpVerdict(
            action="BLOCK", categories=categories, message_code=code,
            source=source, details={"match_count": match_count, "provider_type": provider_type},
        )

    return DlpVerdict(
        action="WARN", categories=categories, message_code=DLP_WARN,
        source=source, details={"match_count": match_count, "provider_type": provider_type},
    )


def evaluate(results: list[ScanResult], provider_type: str = PROVIDER_CLOUD) -> DlpVerdict:
    """Merge scan results from all locations and return a policy verdict.

    Args:
        results:       List of ScanResult objects (one per scanned location).
        provider_type: ``PROVIDER_CLOUD`` or ``PROVIDER_LOCAL`` — selects the policy set.
    """
    all_findings: list[Finding] = []
    for r in results:
        all_findings.extend(r.findings)

    source = _compute_source(results)

    if not all_findings:
        return DlpVerdict(
            action="ALLOW",
            categories=[],
            message_code=DLP_ALLOW,
            source=source,
        )

    categories     = sorted({f.category for f in all_findings})
    block_set      = _BLOCK_BY_PROVIDER.get(provider_type, _CLOUD_BLOCK)
    blocked        = [c for c in categories if c in block_set]
    match_count    = len(all_findings)

    if blocked:
        # Determine message code
        if source == "file" and len(categories) == 1:
            code = DLP_BLOCK_FILE
        elif len(categories) > 1:
            code = DLP_BLOCK_MULTIPLE
        else:
            code = DLP_BLOCK

        return DlpVerdict(
            action="BLOCK",
            categories=categories,
            message_code=code,
            source=source,
            details={
                "match_count": match_count,
                "provider_type": provider_type,
            },
        )

    return DlpVerdict(
        action="WARN",
        categories=categories,
        message_code=DLP_WARN,
        source=source,
        details={
            "match_count": match_count,
            "provider_type": provider_type,
        },
    )
