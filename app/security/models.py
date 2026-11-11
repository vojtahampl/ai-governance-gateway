from dataclasses import dataclass, field


@dataclass
class ContentClassification:
    source_type: str   # user | system | rag | web | tool | agent
    trust_level: str   # trusted | semi_trusted | untrusted
    content_type: str  # plain_text | html | markdown | code | json


@dataclass
class InjectionFinding:
    pattern_id: str
    pattern_name: str
    score_contribution: int
    matched_text_hash: str  # SHA-256 hash of matched text — never plaintext


@dataclass
class SecurityScanResult:
    risk_score: int            # 0–100
    risk_level: str            # low | medium | high | critical
    findings: list[InjectionFinding] = field(default_factory=list)
    recommended_action: str = "allow"  # allow | sanitize | block


@dataclass
class PolicyDecision:
    action: str                         # allow | sanitize | block
    reason: str
    blocked_pattern_ids: list[str] = field(default_factory=list)
    correlation_id: str = ""
