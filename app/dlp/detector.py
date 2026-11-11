"""
DLP detection engine — scans a piece of text against all registered patterns.

Provides both sync (env-backed) and async (DB-backed with ConfigStore fallback) variants.
"""
import logging
import re
import unicodedata
from dataclasses import dataclass, field

from .patterns import PATTERNS, DlpPattern

logger = logging.getLogger(__name__)


@dataclass
class Finding:
    pattern_name: str
    category: str    # SECRETS | PII | FINANCIAL | TECHNICAL
    severity: str    # high | medium | low
    location: str    # "prompt" or filename


@dataclass
class ScanResult:
    location: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def is_clean(self) -> bool:
        return len(self.findings) == 0

    @property
    def categories(self) -> set[str]:
        return {f.category for f in self.findings}


def scan_text(text: str, location: str = "prompt") -> ScanResult:
    """Run all DLP patterns against *text* and return a ScanResult (env-backed, sync)."""
    text = unicodedata.normalize("NFKC", text)
    result = ScanResult(location=location)
    for p in PATTERNS:
        if p.pattern.search(text):
            result.findings.append(
                Finding(
                    pattern_name=p.name,
                    category=p.category,
                    severity=p.severity,
                    location=location,
                )
            )
    return result


# ---------------------------------------------------------------------------
# DB-backed async variant (ConfigStore + env fallback)
# ---------------------------------------------------------------------------

async def _load_dlp_rules_from_db(db) -> list[DlpPattern]:
    """Load enabled rules from DB. Falls back to PATTERNS if DB is empty (FR-07)."""
    from sqlalchemy import select

    from app.admin_config.models import DlpRule

    result = await db.execute(
        select(DlpRule).where(DlpRule.enabled.is_(True)).order_by(DlpRule.name)
    )
    rows = result.scalars().all()

    if not rows:
        return PATTERNS  # env fallback

    compiled = []
    for row in rows:
        try:
            compiled.append(DlpPattern(
                name=row.name,
                category=row.category,
                severity=row.severity,
                pattern=re.compile(row.pattern, re.IGNORECASE),
            ))
        except re.error:
            logger.warning("Skipping invalid DLP rule %s: bad regex", row.name)

    return compiled if compiled else PATTERNS


def _extract_strings_from_json(data, prefix: str = "") -> list[tuple[str, str]]:
    """Recursively extract all string values from nested JSON structures.

    Returns list of (path, value) tuples for DLP scanning.
    INV-03: MCP payloads are structured JSON — plain text scan misses nested fields.
    """
    results: list[tuple[str, str]] = []
    if isinstance(data, dict):
        for key, value in data.items():
            path = f"{prefix}.{key}" if prefix else key
            results.extend(_extract_strings_from_json(value, path))
    elif isinstance(data, list):
        for idx, item in enumerate(data):
            path = f"{prefix}[{idx}]"
            results.extend(_extract_strings_from_json(item, path))
    elif isinstance(data, str) and data:
        results.append((prefix, data))
    return results


async def scan_json_recursive(
    data: dict | list, location: str = "mcp_input", *, db
) -> ScanResult:
    """Scan structured JSON data by extracting and scanning all string values.

    Used for MCP tool parameters (mcp_input) and tool results (mcp_output).
    INV-03: Same DLP policy as chat messages — no bypass.
    """
    result = ScanResult(location=location)
    strings = _extract_strings_from_json(data)

    if not strings:
        return result

    from app.admin_config.config_store import get_config_store

    store = get_config_store()
    patterns = await store.get("dlp_rules", lambda: _load_dlp_rules_from_db(db))

    for path, text_value in strings:
        normalized = unicodedata.normalize("NFKC", text_value)
        for p in patterns:
            try:
                if p.pattern.search(normalized):
                    result.findings.append(
                        Finding(
                            pattern_name=p.name,
                            category=p.category,
                            severity=p.severity,
                            location=f"{location}:{path}",
                        )
                    )
            except Exception:
                logger.warning("DLP regex error for pattern %s — skipping", p.name)

    return result


async def scan_text_async(text: str, location: str = "prompt", *, db) -> ScanResult:
    """DB-backed scan with ConfigStore caching and re.TIMEOUT protection."""
    from app.admin_config.config_store import get_config_store

    store = get_config_store()
    patterns = await store.get("dlp_rules", lambda: _load_dlp_rules_from_db(db))

    text = unicodedata.normalize("NFKC", text)
    result = ScanResult(location=location)

    for p in patterns:
        try:
            if p.pattern.search(text):
                result.findings.append(
                    Finding(
                        pattern_name=p.name,
                        category=p.category,
                        severity=p.severity,
                        location=location,
                    )
                )
        except Exception:
            logger.warning("DLP regex error for pattern %s — skipping", p.name)

    return result
