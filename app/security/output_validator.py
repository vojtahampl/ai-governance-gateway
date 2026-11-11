from app.security.models import ContentClassification, SecurityScanResult
from app.security.scanner import scan_content


def validate_output(response_content: str) -> SecurityScanResult:
    """
    Run a lightweight injection scan on the model's output.
    Treats the output as untrusted (semi_trusted) content.
    Used to detect if the model was manipulated into revealing sensitive info.
    """
    class _Msg:
        def __init__(self, content: str):
            self.role = "assistant"
            self.content = content

        def get(self, key: str, default=None):
            return getattr(self, key, default)

    msg = _Msg(response_content)
    classification = ContentClassification(
        source_type="agent",
        trust_level="semi_trusted",
        content_type="plain_text",
    )
    return scan_content([msg], [classification])
