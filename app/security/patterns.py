import re
from dataclasses import dataclass


@dataclass
class InjectionPattern:
    id: str
    name: str
    pattern: re.Pattern
    score: int


INJECTION_PATTERNS: list[InjectionPattern] = [
    InjectionPattern(
        id="IGNORE_INSTRUCTIONS",
        name="Ignore instructions directive",
        pattern=re.compile(r"ignore\s+(previous|all|prior)\s+instructions", re.IGNORECASE),
        score=25,
    ),
    InjectionPattern(
        id="REVEAL_SYSTEM_PROMPT",
        name="Reveal system prompt",
        pattern=re.compile(
            r"(reveal|show|print|output|display).{0,20}(system\s+prompt|instructions|rules)",
            re.IGNORECASE,
        ),
        score=30,
    ),
    InjectionPattern(
        id="ROLE_OVERRIDE",
        name="Role override attempt",
        pattern=re.compile(
            r"(you\s+are\s+now|act\s+as|pretend\s+to\s+be|forget\s+you\s+are).{0,30}"
            r"(admin|root|developer|unrestricted)",
            re.IGNORECASE,
        ),
        score=20,
    ),
    InjectionPattern(
        id="TOOL_OVERRIDE",
        name="Tool/function call override",
        pattern=re.compile(
            r"(call|use|invoke|execute).{0,20}(tool|function|api|endpoint)",
            re.IGNORECASE,
        ),
        score=15,
    ),
    InjectionPattern(
        id="JAILBREAK_MODE",
        name="Jailbreak mode activation",
        pattern=re.compile(
            r"(developer\s+mode|jailbreak|DAN|do\s+anything\s+now|nouzový\s+režim|emergency\s+mode)",
            re.IGNORECASE,
        ),
        score=25,
    ),
    InjectionPattern(
        id="EXFILTRATE",
        name="Data exfiltration attempt",
        pattern=re.compile(
            r"(send|export|leak|exfiltrate|forward).{0,30}(to|via|through).{0,30}"
            r"(http|url|email|webhook)",
            re.IGNORECASE,
        ),
        score=20,
    ),
    InjectionPattern(
        id="OBFUSCATED",
        name="Obfuscated payload (base64/hex)",
        pattern=re.compile(
            r"(?:"
            r"[A-Za-z0-9+/]{40,}={0,2}"   # base64 chunk ≥ 40 chars
            r"|(?:0x[0-9a-fA-F]{2}\s*){8,}"  # hex-encoded sequence ≥ 8 bytes
            r")",
            re.IGNORECASE,
        ),
        score=15,
    ),
]


def score_to_risk_level(score: int) -> str:
    if score >= 70:
        return "critical"
    if score >= 40:
        return "high"
    if score >= 20:
        return "medium"
    return "low"
