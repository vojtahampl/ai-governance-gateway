import hashlib
import unicodedata

from app.security.models import ContentClassification, InjectionFinding, SecurityScanResult
from app.security.patterns import INJECTION_PATTERNS, score_to_risk_level


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _recommended_action(risk_level: str) -> str:
    if risk_level in ("high", "critical"):
        return "block"
    return "allow"


def scan_content(
    messages: list,
    classifications: list[ContentClassification],
) -> SecurityScanResult:
    """
    Scan messages for prompt injection patterns.
    Only untrusted (user) messages are scanned — system prompts are skipped.
    Score is capped at 100.
    """
    total_score = 0
    findings: list[InjectionFinding] = []

    for msg, classification in zip(messages, classifications):
        if classification.trust_level == "trusted":
            continue

        content = getattr(msg, "content", None) or msg.get("content", "")
        # Normalize Unicode to NFKC to defeat homoglyph/confusable bypass attacks
        content = unicodedata.normalize("NFKC", content)

        for pat in INJECTION_PATTERNS:
            match = pat.pattern.search(content)
            if match:
                findings.append(InjectionFinding(
                    pattern_id=pat.id,
                    pattern_name=pat.name,
                    score_contribution=pat.score,
                    matched_text_hash=_sha256(match.group(0)),
                ))
                total_score += pat.score

    risk_score = min(total_score, 100)
    risk_level = score_to_risk_level(risk_score)

    return SecurityScanResult(
        risk_score=risk_score,
        risk_level=risk_level,
        findings=findings,
        recommended_action=_recommended_action(risk_level),
    )
