"""Fail-loud on unsupported OpenAI fields (revalidation C2/ARCH-01).

The old behavior silently dropped `tools`, `response_format`, `top_p` —
a client got a degraded answer with no signal. These tests pin the new
contract: unsupported fields are a 422 naming the field.
"""

import pytest
from pydantic import ValidationError

from app.api.v1.chat import ChatRequest

BASE = {
    "model": "gpt-4o-mini",
    "messages": [{"role": "user", "content": "hi"}],
}


@pytest.mark.parametrize("field,value", [
    ("tools", [{"type": "function", "function": {"name": "f"}}]),
    ("response_format", {"type": "json_object"}),
    ("top_p", 0.5),
    ("n", 2),
    ("frequency_penalty", 0.1),
])
def test_unsupported_openai_field_is_rejected_naming_it(field, value):
    with pytest.raises(ValidationError) as exc:
        ChatRequest(**BASE, **{field: value})
    assert field in str(exc.value)


def test_unknown_message_key_is_rejected():
    with pytest.raises(ValidationError) as exc:
        ChatRequest(model="gpt-4o-mini",
                    messages=[{"role": "user", "content": "hi", "name": "alice"}])
    assert "name" in str(exc.value)


def test_supported_subset_still_passes():
    req = ChatRequest(**BASE, max_tokens=10, temperature=0.2, stream=True,
                      metadata={"request_id": "r1"})
    assert req.stream is True
