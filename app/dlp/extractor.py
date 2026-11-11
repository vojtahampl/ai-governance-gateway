"""
Text extraction from uploaded files.

Phase 1 supported formats:
  .txt  .md  .log  .csv  .json  .xml  .yaml  .yml
"""
import csv
import io
import json
import logging
from pathlib import Path

import defusedxml.ElementTree as ET  # noqa: N817

logger = logging.getLogger(__name__)

ALLOWED_EXTENSIONS: frozenset[str] = frozenset(
    {".txt", ".md", ".log", ".csv", ".json", ".xml", ".yaml", ".yml"}
)

MAX_FILE_SIZE: int = 10 * 1024 * 1024   # 10 MB per file
MAX_FILES: int = 5
MAX_TOTAL_SIZE: int = 20 * 1024 * 1024  # 20 MB total


class ExtractionError(ValueError):
    """Raised when a file cannot be accepted or parsed."""


def _decode(content: bytes) -> str:
    """Best-effort UTF-8 decode, fall back to latin-1."""
    try:
        return content.decode("utf-8", errors="replace")
    except Exception:
        return content.decode("latin-1", errors="replace")


def extract_text(content: bytes, filename: str) -> str:
    """
    Extract searchable text from *content*.

    Raises ExtractionError for unsupported or oversized files.
    Returns plain text suitable for DLP scanning.
    """
    if len(content) > MAX_FILE_SIZE:
        raise ExtractionError(
            f"File '{filename}' exceeds maximum allowed size of {MAX_FILE_SIZE // (1024 * 1024)} MB."
        )

    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ExtractionError(
            f"File type '{ext}' is not supported. "
            f"Allowed formats: {', '.join(sorted(ALLOWED_EXTENSIONS))}."
        )

    raw = _decode(content)

    # Plain text / markdown / log / YAML — return as-is
    if ext in {".txt", ".md", ".log", ".yaml", ".yml"}:
        return raw

    # CSV — flatten all cells to a single text block
    if ext == ".csv":
        try:
            reader = csv.reader(io.StringIO(raw))
            return "\n".join(",".join(row) for row in reader)
        except Exception:
            logger.warning("CSV parse failed for '%s', falling back to raw text", filename)
            return raw

    # JSON — pretty-print so all values appear as plain text
    if ext == ".json":
        try:
            parsed = json.loads(raw)
            return json.dumps(parsed, ensure_ascii=False, indent=2)
        except Exception:
            logger.warning("JSON parse failed for '%s', falling back to raw text", filename)
            return raw

    # XML — extract all text nodes and attribute values
    if ext == ".xml":
        try:
            root = ET.fromstring(raw)
            parts: list[str] = []
            for elem in root.iter():
                if elem.text and elem.text.strip():
                    parts.append(elem.text.strip())
                if elem.tail and elem.tail.strip():
                    parts.append(elem.tail.strip())
                parts.extend(v for v in elem.attrib.values() if v.strip())
            return "\n".join(parts)
        except Exception:
            logger.warning("XML parse failed for '%s', falling back to raw text", filename)
            return raw

    # Fallback (should not be reached given the extension check above)
    return raw
