import json
import logging
import re
import sys
from datetime import datetime, timezone

# Shape-based scrubbing (revalidation C7a/GDPR-01): the allowlist below
# controls WHICH fields reach the log; these patterns control WHAT their
# values may contain. Fields like `admin` or `user` legitimately exist for
# audit attribution — but an e-mail address in an OPERATIONAL log is personal
# data with no retention control, so the shape is replaced, not the field.
# Pattern source: the same shapes the DLP engine blocks at the request layer.
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_SECRET_RES = (
    re.compile(r"\bsk_(?:live|test)_[a-zA-Z0-9]{8,}\b"),
    re.compile(r"\bsk-[a-zA-Z0-9_-]{16,}\b"),
    re.compile(r"\bgw-[a-zA-Z0-9]{16,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b"),
)
_EMAIL_PLACEHOLDER = "[email-redacted]"
_SECRET_PLACEHOLDER = "[secret-redacted]"


def scrub_value(value):
    """Replace e-mail- and secret-shaped substrings in any nested value."""
    if isinstance(value, str):
        scrubbed = _EMAIL_RE.sub(_EMAIL_PLACEHOLDER, value)
        for pattern in _SECRET_RES:
            scrubbed = pattern.sub(_SECRET_PLACEHOLDER, scrubbed)
        return scrubbed
    if isinstance(value, dict):
        return {key: scrub_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub_value(item) for item in value]
    return value


class StructuredJSONFormatter(logging.Formatter):
    """Formats log records as structured JSON for log aggregation systems.

    Povolena pole se VYNUCUJI. Drive existoval `SAFE_FIELDS`, ktery se nikde
    nepouzival: smycka mela blocklist internich atributu `LogRecord` a vsechno
    ostatni pustila do logu. Deklarovany allowlist byl tedy jen dekorace a
    jakekoli `extra=` pole — vcetne obsahu, ktery do provozniho logu nepatri —
    se do nej dostalo.

    Co neni na seznamu, se zahodi a jmeno se vykaze v `dropped_fields`, aby bylo
    videt, ze se neco zahodilo. Tiche zahozeni by bylo stejne spatne jako tichy
    prusak.
    """

    #: Zakladni pole, ktera formatter vyplnuje sam.
    BASE_FIELDS = frozenset({
        "timestamp", "level", "service", "logger", "message", "exception",
    })

    #: Provozni pole, ktera kod skutecne pouziva v `extra=`. Seznam je zamerne
    #: vycet, ne vzor — nove pole se musi pridat vedome.
    SAFE_FIELDS = frozenset({
        "action", "admin", "anomalies", "categories", "category", "changes",
        "client_id", "count", "dlp_action", "dlp_categories", "dpa_id",
        "duration_ms", "environment", "event", "fields", "key", "provider_key",
        "provider_type", "purpose", "purpose_id", "request_id", "result",
        "risk_level", "risk_score", "rows_deleted", "rule_id", "rule_name",
        "table", "tier", "user", "value", "version",
    })

    #: Strop na delku jedne hodnoty. Pole jako `value` nebo `changes` nesou
    #: konfiguracni data, takze omezeni delky je posledni pojistka proti tomu,
    #: aby se do logu dostal cely obsah.
    MAX_VALUE_LENGTH = 2000

    _RECORD_INTERNALS = frozenset({
        "name", "msg", "args", "levelname", "levelno", "pathname",
        "filename", "module", "funcName", "lineno", "created",
        "msecs", "relativeCreated", "thread", "threadName",
        "processName", "process", "message", "exc_info", "exc_text",
        "stack_info", "taskName",
    })

    def _truncate(self, value):
        if isinstance(value, str) and len(value) > self.MAX_VALUE_LENGTH:
            return value[: self.MAX_VALUE_LENGTH] + f"...[truncated {len(value)} chars]"
        return value

    def format(self, record: logging.LogRecord) -> str:
        # Typ je potreba napsat: z literalu by se odvodil `dict[str, str]`, ale
        # `dropped_fields` je seznam a provozni pole mohou byt cisla i struktury.
        log_entry: dict[str, object] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "service": "ai-llm-gateway",
            "logger": record.name,
            "message": scrub_value(record.getMessage()),
        }

        dropped: list[str] = []
        for key, value in record.__dict__.items():
            if key in self._RECORD_INTERNALS or key in self.BASE_FIELDS:
                continue
            if key in self.SAFE_FIELDS:
                log_entry[key] = self._truncate(scrub_value(value))
            else:
                dropped.append(key)

        if dropped:
            log_entry["dropped_fields"] = sorted(dropped)

        if record.exc_info:
            log_entry["exception"] = scrub_value(self.formatException(record.exc_info))

        return json.dumps(log_entry, default=str)


def configure_logging(log_level: str = "INFO") -> None:
    """Configure structured JSON logging for the application."""
    root_logger = logging.getLogger()
    root_logger.setLevel(getattr(logging, log_level.upper(), logging.INFO))

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(StructuredJSONFormatter())

    root_logger.handlers.clear()
    root_logger.addHandler(handler)

    # Reduce noise from libraries
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
    logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)
