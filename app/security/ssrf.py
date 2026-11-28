"""SSRF protection — URL validation for MCP Server Registry (INV-08).

Validates URLs at registration time and at runtime (DNS rebinding protection).
"""

import asyncio
import ipaddress
import logging
import socket
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

# Private/reserved IP ranges that must never be reached via MCP proxy
_BLOCKED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    # IPv6
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]


class SSRFValidationError(Exception):
    """Raised when a URL fails SSRF validation."""


class SSRFResolutionError(SSRFValidationError):
    """Jmeno se nepodarilo prelozit.

    Je to jiny stav nez "prelozilo se do privatniho rozsahu": neprelozitelne jmeno
    neni utok, je to porucha. Volajici se proto muze rozhodnout, ze to zkusi a necha
    chybu na HTTP klientovi, misto aby pozadavek odmitl jako SSRF."""


#: NAT64 well-known prefix (RFC 6052): the low 32 bits embed an IPv4 address.
_NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")


def _is_private_ip(ip_str: str) -> bool:
    """True for any address a server-side request must not reach (audit 2G3).

    `not is_global` catches loopback, private, link-local, multicast, reserved,
    benchmarking and unspecified ranges in one rule (the previous enumerated
    blocklist missed 224.0.0.0/4, 240.0.0.0/4 and the IPv6 forms). IPv4-mapped
    IPv6 (``::ffff:127.0.0.1``), 6to4 (``2002::/16``) and NAT64 (``64:ff9b::/96``)
    are unwrapped first so an embedded loopback/metadata address is judged on
    the IPv4 it actually reaches.
    """
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # unparseable = blocked (fail closed)
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        elif addr.sixtofour is not None:
            addr = addr.sixtofour
        elif addr in _NAT64_PREFIX:
            addr = ipaddress.ip_address(int(addr) & 0xFFFFFFFF)
    # `is_global` covers private/loopback/link-local/unspecified, but IPv4
    # multicast (224.0.0.0/4) reports is_global, so call it out explicitly;
    # is_reserved (e.g. 240.0.0.0/4) is belt-and-suspenders.
    return not addr.is_global or addr.is_multicast or addr.is_reserved


def validate_url_format(url: str) -> str:
    """Validate URL format and scheme. Returns normalized URL.

    Raises SSRFValidationError on invalid URL.
    """
    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise SSRFValidationError(
            f"Invalid URL scheme '{parsed.scheme}' — only http/https allowed"
        )

    if not parsed.hostname:
        raise SSRFValidationError("URL has no hostname")

    # Block IP literals in private ranges (domain names checked via DNS at runtime)
    try:
        ipaddress.ip_address(parsed.hostname)
        # It's an IP literal — check against private ranges
        if _is_private_ip(parsed.hostname):
            raise SSRFValidationError(
                f"URL hostname '{parsed.hostname}' is a private/reserved IP address"
            )
    except ValueError:
        pass  # hostname is a domain name — will be checked via DNS at runtime

    return url


async def validate_url_runtime(url: str) -> str:
    """Runtime SSRF validation with DNS resolution check (INV-08: DNS rebinding protection).

    Resolves the hostname and checks that resolved IPs are not in private ranges.
    Must be called before every MCP proxy request, not just at registration.

    Returns the URL if valid. Raises SSRFValidationError otherwise.
    """
    validate_url_format(url)

    parsed = urlparse(url)
    hostname = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    loop = asyncio.get_event_loop()
    try:
        addrinfo = await loop.getaddrinfo(
            hostname, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM
        )
    except socket.gaierror as e:
        raise SSRFResolutionError(f"DNS resolution failed for '{hostname}': {e}") from e

    if not addrinfo:
        raise SSRFResolutionError(f"No DNS records found for '{hostname}'")

    validated_ip = ""
    for family, _type, _proto, _canonname, sockaddr in addrinfo:
        # AF_INET6 sockaddr is a 4-tuple, so typeshed widens element 0 to
        # `str | int`; for both families it is always the address string.
        ip_str = str(sockaddr[0])
        if _is_private_ip(ip_str):
            raise SSRFValidationError(
                f"DNS for '{hostname}' resolved to private IP {ip_str} — possible DNS rebinding attack"
            )
        if not validated_ip:
            validated_ip = ip_str

    # Return the validated IP so the caller can connect to THAT address instead
    # of resolving the name a second time — closing the check-then-connect DNS
    # rebinding window for plaintext requests (audit G9). For TLS, a rebind to a
    # different IP also fails certificate validation against the hostname.
    return validated_ip
