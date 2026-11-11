import uuid

from app.config.settings import get_settings
from app.security.models import PolicyDecision, SecurityScanResult


def evaluate_policy(scan_result: SecurityScanResult, *, block_threshold: str | None = None) -> PolicyDecision:
    """
    Translate scan result into a policy decision.

    Thresholds (configurable via admin panel or settings):
      low      → block low+medium+high+critical
      medium   → block medium+high+critical
      high     → block high+critical (default)
      critical → block critical only
    """
    if not block_threshold:
        settings = get_settings()
        block_threshold = getattr(settings, "security_block_threshold", "high")

    _threshold_map = {
        "low": {"low", "medium", "high", "critical"},
        "medium": {"medium", "high", "critical"},
        "high": {"high", "critical"},
        "critical": {"critical"},
    }
    _block_levels = _threshold_map.get(block_threshold, {"high", "critical"})

    correlation_id = str(uuid.uuid4())

    if scan_result.risk_level in _block_levels:
        blocked_ids = [f.pattern_id for f in scan_result.findings]
        return PolicyDecision(
            action="block",
            reason=f"Risk level '{scan_result.risk_level}' exceeds policy threshold",
            blocked_pattern_ids=blocked_ids,
            correlation_id=correlation_id,
        )

    return PolicyDecision(
        action="allow",
        reason=f"Risk level '{scan_result.risk_level}' within acceptable threshold",
        blocked_pattern_ids=[],
        correlation_id=correlation_id,
    )
