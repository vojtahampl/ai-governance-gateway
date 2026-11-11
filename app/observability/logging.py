import json
import logging
import sys
from datetime import datetime, timezone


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
            "message": record.getMessage(),
        }

        dropped: list[str] = []
        for key, value in record.__dict__.items():
            if key in self._RECORD_INTERNALS or key in self.BASE_FIELDS:
                continue
            if key in self.SAFE_FIELDS:
                log_entry[key] = self._truncate(value)
            else:
                dropped.append(key)

        if dropped:
            log_entry["dropped_fields"] = sorted(dropped)

        if record.exc_info:
            log_entry["exception"] = self.formatException(record.exc_info)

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
