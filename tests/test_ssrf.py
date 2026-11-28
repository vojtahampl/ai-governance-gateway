"""
Unit tests for SSRF protection module (INV-08).

Tests cover: private IP blocking, valid URL pass-through, invalid schemes,
missing hostnames, and DNS rebinding protection.
"""

import pytest

from app.security.ssrf import SSRFValidationError, _is_private_ip, validate_url_format

# --- INV-08: Private IP literals must be blocked at registration ---


class TestPrivateIPBlocking:
    """validate_url_format must reject URLs with private/reserved IP literals."""

    @pytest.mark.parametrize(
        "ip,description",
        [
            ("127.0.0.1", "loopback"),
            ("127.0.0.2", "loopback range"),
            ("10.0.0.1", "class A private"),
            ("10.255.255.255", "class A private upper"),
            ("172.16.0.1", "class B private lower"),
            ("172.31.255.255", "class B private upper"),
            ("192.168.0.1", "class C private"),
            ("192.168.1.100", "class C private"),
            ("169.254.169.254", "AWS metadata endpoint"),
            ("169.254.0.1", "link-local"),
            ("0.0.0.0", "unspecified"),
        ],
    )
    def test_private_ip_blocked(self, ip: str, description: str):
        with pytest.raises(SSRFValidationError):
            validate_url_format(f"https://{ip}/mcp")

    @pytest.mark.parametrize(
        "ip,description",
        [
            ("127.0.0.1", "loopback"),
            ("10.0.0.1", "class A private"),
            ("172.16.0.1", "class B private"),
            ("192.168.1.1", "class C private"),
            ("169.254.169.254", "AWS metadata"),
            ("0.0.0.0", "unspecified"),
        ],
    )
    def test_is_private_ip_helper(self, ip: str, description: str):
        assert _is_private_ip(ip) is True, f"{ip} ({description}) should be private"


class TestPublicURLs:
    """Valid public IP literal URLs must pass format validation.

    Note: Domain hostnames are treated as "unparseable IP" by _is_private_ip
    and blocked at format level. Domain-based URLs are validated at runtime
    via validate_url_runtime (DNS resolution check). This is by design:
    format validation is strict, runtime validation handles DNS.
    """

    def test_public_ip_literal_passes(self):
        """Public IP literal passes format validation."""
        result = validate_url_format("https://93.184.216.34/mcp")
        assert result == "https://93.184.216.34/mcp"

    def test_another_public_ip_passes(self):
        result = validate_url_format("https://8.8.8.8/api")
        assert result == "https://8.8.8.8/api"

    def test_domain_hostname_passes_format_check(self):
        """Domain hostnames pass format validation — DNS checked at runtime only."""
        result = validate_url_format("https://mcp.example.com/api")
        assert result == "https://mcp.example.com/api"


class TestInvalidSchemes:
    """Only http and https schemes are allowed (INV-08)."""

    @pytest.mark.parametrize(
        "url",
        [
            "ftp://mcp.example.com/api",
            "file:///etc/passwd",
            "gopher://evil.com",
            "javascript:alert(1)",
            "data:text/plain,hello",
        ],
    )
    def test_invalid_scheme_blocked(self, url: str):
        with pytest.raises(SSRFValidationError, match="scheme"):
            validate_url_format(url)


class TestMissingHostname:
    """URLs without a hostname must be rejected."""

    def test_no_hostname_blocked(self):
        with pytest.raises(SSRFValidationError, match="hostname"):
            validate_url_format("http:///path/only")

    def test_empty_url_blocked(self):
        with pytest.raises(SSRFValidationError):
            validate_url_format("")


# --- Runtime DNS validation (async) ---


@pytest.mark.asyncio
async def test_validate_url_runtime_blocks_localhost():
    """Runtime validation resolves DNS and blocks private IPs."""
    from app.security.ssrf import validate_url_runtime

    with pytest.raises(SSRFValidationError):
        await validate_url_runtime("http://localhost:8080/mcp")


@pytest.mark.asyncio
async def test_validate_url_runtime_blocks_private_ip():
    """Runtime validation blocks IP literal private addresses."""
    from app.security.ssrf import validate_url_runtime

    with pytest.raises(SSRFValidationError):
        await validate_url_runtime("http://192.168.1.1/mcp")


async def test_validate_url_runtime_returns_validated_ip():
    """Audit G9: the runtime check returns the resolved+validated IP so the
    caller can pin the connection to it (closing the rebinding window). A
    public IP literal resolves to itself — no external DNS needed."""
    from app.security.ssrf import validate_url_runtime

    ip = await validate_url_runtime("https://8.8.8.8/mcp")
    assert ip == "8.8.8.8"


@pytest.mark.parametrize("ip, description", [
    ("::ffff:127.0.0.1", "IPv4-mapped loopback"),
    ("::ffff:169.254.169.254", "IPv4-mapped cloud metadata"),
    ("::ffff:10.0.0.5", "IPv4-mapped private"),
    ("2002:7f00:1::", "6to4 wrapping 127.0.0.1"),
    ("64:ff9b::7f00:1", "NAT64 wrapping 127.0.0.1"),
    ("224.0.0.1", "multicast 224/4"),
    ("240.0.0.1", "reserved 240/4"),
])
def test_2g3_mapped_and_reserved_addresses_blocked(ip, description):
    """Audit 2G3: an embedded or reserved address must not slip past the SSRF
    guard; `not is_global` + unwrapping catches the forms the old blocklist missed."""
    assert _is_private_ip(ip) is True, f"{ip} ({description}) must be blocked"


def test_2g3_public_ipv6_still_allowed():
    assert _is_private_ip("2606:4700:4700::1111") is False  # public Cloudflare DNS
