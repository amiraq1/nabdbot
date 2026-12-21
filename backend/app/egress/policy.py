"""Pure Python stdlib egress / SSRF protection policy module (SEC-03 / PR-4).

Enforces ``docs/PRD-v1.3.md`` (SEC-03, TC-SEC-09..15, TC-SEC-38) and
``config/timings.json`` ``egress_proxy`` bounds:
- 15s request timeout, max 3 redirects, 2 MiB decompressed cap, 10:1 max ratio
- Only ``http`` and ``https`` schemes; only ports ``80`` and ``443``
- Rejection of URL credentials, localhost/internal names, cloud metadata
  endpoints (``169.254.169.254``, ``fd00:ec2::254``, ``metadata.google.internal``),
  alternative IPv4 notations (hex ``0x``, decimal integer, octal, shorthand),
  IPv4-mapped IPv6 (``::ffff:0:0/96``), IPv4-compatible IPv6 (``::/96``), and
  deceptive/malformed IDN or punycode labels
- Injectable DNS resolution validation requiring ALL A/AAAA records to be public
  with explicit Socket Pinning guidance to mitigate DNS rebinding
- Redirect hop/chain validation (max 3 hops, revalidating every hop, rejecting
  ``https`` -> ``http`` downgrade)
- Response Content-Length, decompressed byte cap (2 MiB), compression ratio,
  and strict MIME type allowlist checking without performing network I/O.
"""

from __future__ import annotations

from dataclasses import dataclass
import inspect
import ipaddress
import json
import math
from pathlib import Path
import re
import socket
from typing import Any, Callable, Iterable, Mapping
import unicodedata
from urllib.parse import urljoin, urlsplit, urlunsplit
import zlib

DEFAULT_TIMINGS_PATH = Path(__file__).resolve().parents[3] / "config" / "timings.json"

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
ALLOWED_PORTS: frozenset[int] = frozenset({80, 443})
DEFAULT_REQUEST_TIMEOUT_SECONDS: int = 15
DEFAULT_MAX_REDIRECTS: int = 3
DEFAULT_MAX_RESPONSE_BYTES: int = 2 * 1024 * 1024  # 2,097,152 bytes (2 MiB)
DEFAULT_MAX_DECOMPRESSION_RATIO: int = 10

ALLOWED_CONTENT_TYPES: frozenset[str] = frozenset(
    {
        "text/html",
        "text/plain",
        "application/json",
        "application/xhtml+xml",
    }
)
ALLOWED_CONTENT_ENCODINGS: frozenset[str] = frozenset(
    {"identity", "gzip", "x-gzip", "deflate"}
)

MAX_URL_LENGTH: int = 8192

DNS_REBINDING_NOTE: str = (
    "DNS rebinding mitigation (TC-SEC-12): callers MUST pin the outbound socket "
    "directly to one of the validated `pinned_ips` returned by "
    "resolve_and_validate() rather than re-resolving `host` at connect time, "
    "while preserving `sni_host` for TLS SNI/certificate verification and `Host` "
    "header matching. Never cache DNS answers across redirect hops or retries."
)

BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "169.254.169.254",
        "fd00:ec2::254",
    }
)
BLOCKED_METADATA_IPS: frozenset[ipaddress.IPv4Address | ipaddress.IPv6Address] = frozenset(
    {
        ipaddress.IPv4Address("169.254.169.254"),  # AWS/GCP/Azure IMDS
        ipaddress.IPv4Address("169.254.170.2"),    # AWS ECS task metadata
        ipaddress.IPv4Address("100.100.100.200"),  # Alibaba Cloud metadata
        ipaddress.IPv6Address("fd00:ec2::254"),    # AWS IPv6 IMDS
    }
)

BLOCKED_LOCALHOST_NAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
    }
)
BLOCKED_HOST_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".arpa",
    ".home",
    ".lan",
    ".corp",
    ".intranet",
    ".private",
)

BLOCKED_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),       # RFC 1122 "This" network / unspecified
    ipaddress.IPv4Network("10.0.0.0/8"),      # RFC 1918 private
    ipaddress.IPv4Network("100.64.0.0/10"),   # RFC 6598 CGNAT
    ipaddress.IPv4Network("127.0.0.0/8"),     # RFC 1122 loopback
    ipaddress.IPv4Network("169.254.0.0/16"),  # RFC 3927 link-local & cloud metadata
    ipaddress.IPv4Network("172.16.0.0/12"),   # RFC 1918 private
    ipaddress.IPv4Network("192.0.0.0/24"),    # RFC 6890 IETF protocol assignments
    ipaddress.IPv4Network("192.0.2.0/24"),    # RFC 5737 TEST-NET-1
    ipaddress.IPv4Network("192.88.99.0/24"),  # RFC 7526 deprecated 6to4 relay
    ipaddress.IPv4Network("192.168.0.0/16"),  # RFC 1918 private
    ipaddress.IPv4Network("198.18.0.0/15"),   # RFC 2544 benchmarking
    ipaddress.IPv4Network("198.51.100.0/24"), # RFC 5737 TEST-NET-2
    ipaddress.IPv4Network("203.0.113.0/24"),  # RFC 5737 TEST-NET-3
    ipaddress.IPv4Network("224.0.0.0/4"),     # RFC 5771 multicast
    ipaddress.IPv4Network("240.0.0.0/4"),     # RFC 1112 reserved & 255.255.255.255
)

IPV4_MAPPED_NETWORK = ipaddress.IPv6Network("::ffff:0:0/96")
IPV4_COMPATIBLE_NETWORK = ipaddress.IPv6Network("::/96")

BLOCKED_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    IPV4_COMPATIBLE_NETWORK,                  # ::/128, ::1/128, & IPv4-compatible ::/96
    IPV4_MAPPED_NETWORK,                      # IPv4-mapped ::ffff:0:0/96
    ipaddress.IPv6Network("::ffff:0:0:0/96"), # RFC 2765 IPv4-translated SIIT
    ipaddress.IPv6Network("64:ff9b::/96"),    # RFC 6052 NAT64 well-known
    ipaddress.IPv6Network("64:ff9b:1::/48"),  # RFC 8215 NAT64 local-use
    ipaddress.IPv6Network("100::/64"),        # RFC 6666 discard-only
    ipaddress.IPv6Network("2001::/32"),       # RFC 4380 Teredo
    ipaddress.IPv6Network("2001:2::/48"),     # RFC 5180 benchmarking
    ipaddress.IPv6Network("2001:db8::/32"),   # RFC 3849 documentation
    ipaddress.IPv6Network("2002::/16"),       # RFC 3056 6to4
    ipaddress.IPv6Network("fc00::/7"),        # RFC 4193 unique local (incl. fd00:ec2::254)
    ipaddress.IPv6Network("fe80::/10"),       # RFC 4291 link-local
    ipaddress.IPv6Network("fec0::/10"),       # RFC 3879 deprecated site-local
    ipaddress.IPv6Network("ff00::/8"),        # RFC 4291 multicast
)

_NUMERIC_IP_PART_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")
_CANONICAL_OCTET_RE = re.compile(r"^(?:0|[1-9][0-9]{0,2})$")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_MEDIA_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9!#$&^_.+-]*/[a-z0-9][a-z0-9!#$&^_.+-]*$")
_URL_UNSAFE_DELIMS = frozenset("/\\@:?#[]% \t\r\n")

# Cyrillic/Greek characters visually confusable with Latin characters (homograph defense).
_CONFUSABLE_NON_LATIN_CHARS: frozenset[str] = frozenset(
    "асеіјорѕхуӏԁԛԝ"  # Cyrillic lowercase homoglyphs
    "АВСЕНІКМОРТХЅЈ"  # Cyrillic uppercase homoglyphs
    "αεικμονορστυχ"   # Greek lowercase homoglyphs
    "ΑΒΕΖΗΙΚΜΝΟΡΤΧΥ"  # Greek uppercase homoglyphs
)
_CJK_JAPANESE_SCRIPTS: frozenset[str] = frozenset({"CJK", "HIRAGANA", "KATAKANA"})


class EgressPolicyError(ValueError):
    """Base exception for all egress and SSRF policy violations."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.detail = message
        super().__init__(f"[{code}] {message}")


class URLValidationError(EgressPolicyError):
    """Raised when a URL violates scheme, credential, port, host, or IDN rules."""


class BlockedHostError(EgressPolicyError):
    """Raised when a hostname targets localhost, metadata, or internal suffixes."""


class BlockedAddressError(EgressPolicyError):
    """Raised when an IP address is non-public, mapped/compatible, or metadata."""


class DNSValidationError(EgressPolicyError):
    """Raised when DNS resolution fails, returns empty, or yields non-public IPs."""


class RedirectValidationError(EgressPolicyError):
    """Raised when redirect hop count, downgrade, or target URL validation fails."""


class ResponseValidationError(EgressPolicyError):
    """Raised when response size, decompression ratio, timeout, or MIME fails."""


def _require_strict_int(value: Any, field_name: str) -> int:
    """Validate that a policy/limit integer field is a real int (not bool or float)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer, got {type(value).__name__}")
    return value


@dataclass(frozen=True, slots=True)
class EgressPolicy:
    """Immutable egress policy limits loaded from ``config/timings.json``."""

    request_timeout_seconds: int = DEFAULT_REQUEST_TIMEOUT_SECONDS
    max_redirects: int = DEFAULT_MAX_REDIRECTS
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    max_decompression_ratio: int = DEFAULT_MAX_DECOMPRESSION_RATIO
    allowed_ports: frozenset[int] = ALLOWED_PORTS
    allowed_schemes: frozenset[str] = ALLOWED_SCHEMES
    allowed_content_types: frozenset[str] = ALLOWED_CONTENT_TYPES
    allow_idn: bool = True

    def __post_init__(self) -> None:
        _require_strict_int(self.request_timeout_seconds, "request_timeout_seconds")
        _require_strict_int(self.max_redirects, "max_redirects")
        _require_strict_int(self.max_response_bytes, "max_response_bytes")
        _require_strict_int(self.max_decompression_ratio, "max_decompression_ratio")
        if not (3 <= self.request_timeout_seconds <= 30):
            raise ValueError("request_timeout_seconds must be within [3, 30]")
        if not (0 <= self.max_redirects <= 3):
            raise ValueError("max_redirects must be within [0, 3]")
        if not (65536 <= self.max_response_bytes <= DEFAULT_MAX_RESPONSE_BYTES):
            raise ValueError(
                f"max_response_bytes must be within [65536, {DEFAULT_MAX_RESPONSE_BYTES}]"
            )
        if not (1 <= self.max_decompression_ratio <= 10):
            raise ValueError("max_decompression_ratio must be within [1, 10]")
        if (
            not isinstance(self.allowed_ports, (frozenset, set))
            or not self.allowed_ports
            or not all(
                isinstance(p, int) and not isinstance(p, bool) for p in self.allowed_ports
            )
            or not self.allowed_ports.issubset(ALLOWED_PORTS)
        ):
            raise ValueError("allowed_ports must be a non-empty subset of {80, 443}")
        if (
            not isinstance(self.allowed_schemes, (frozenset, set))
            or not self.allowed_schemes
            or not all(isinstance(s, str) for s in self.allowed_schemes)
            or not self.allowed_schemes.issubset(ALLOWED_SCHEMES)
        ):
            raise ValueError("allowed_schemes must be a non-empty subset of {'http', 'https'}")
        if (
            not isinstance(self.allowed_content_types, (frozenset, set))
            or not self.allowed_content_types
            or not all(isinstance(ct, str) for ct in self.allowed_content_types)
            or not self.allowed_content_types.issubset(ALLOWED_CONTENT_TYPES)
        ):
            raise ValueError(
                f"allowed_content_types must be a non-empty subset of {sorted(ALLOWED_CONTENT_TYPES)}"
            )
        if not isinstance(self.allow_idn, bool):
            raise ValueError("allow_idn must be a bool")


DEFAULT_POLICY = EgressPolicy()


@dataclass(frozen=True, slots=True)
class ValidatedURL:
    """Canonicalized URL metadata produced by :func:`validate_url`."""

    original_url: str
    normalized_url: str
    scheme: str
    host: str
    unicode_host: str
    port: int
    is_ip_literal: bool
    ip_address: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    is_idn: bool


@dataclass(frozen=True, slots=True)
class DNSResolutionResult:
    """Validated DNS answers for Socket Pinning against DNS rebinding."""

    host: str
    port: int
    pinned_ips: tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]
    sni_host: str
    rebinding_mitigation: str = DNS_REBINDING_NOTE


@dataclass(frozen=True, slots=True)
class RedirectHopResult:
    """Validation result for a single URL or redirect hop."""

    hop_number: int
    validated_url: ValidatedURL
    dns_result: DNSResolutionResult | None = None


@dataclass(frozen=True, slots=True)
class ResponseLimitsResult:
    """Validated response limits and normalized MIME type."""

    content_type: str
    content_length: int | None
    content_encoding: str
    compressed_size: int | None
    decompressed_size: int | None


def load_egress_policy(timings_path: Path | str | None = None) -> EgressPolicy:
    """Load and strictly validate ``egress_proxy`` bounds from ``config/timings.json``."""
    path = Path(timings_path) if timings_path is not None else DEFAULT_TIMINGS_PATH
    data = json.loads(path.read_text(encoding="utf-8"))
    egress = data["egress_proxy"]
    raw_ports = egress["allowed_ports"]
    if isinstance(raw_ports, (str, bytes)) or not isinstance(raw_ports, Iterable):
        raise ValueError("allowed_ports must be an iterable of integers")
    return EgressPolicy(
        request_timeout_seconds=_require_strict_int(
            egress["request_timeout_seconds"], "request_timeout_seconds"
        ),
        max_redirects=_require_strict_int(egress["max_redirects"], "max_redirects"),
        max_response_bytes=_require_strict_int(
            egress["max_response_bytes"], "max_response_bytes"
        ),
        max_decompression_ratio=_require_strict_int(
            egress["max_decompression_ratio"], "max_decompression_ratio"
        ),
        allowed_ports=frozenset(
            _require_strict_int(p, "allowed_ports[]") for p in raw_ports
        ),
    )


def validate_ip_address(
    ip_or_str: str | ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Validate that an IP address is strictly global/public and not metadata or mapped.

    Blocks loopback, RFC1918/ULA private, link-local, multicast, reserved,
    unspecified, CGNAT, documentation/benchmark ranges, cloud metadata IPs
    (``169.254.169.254``, ``fd00:ec2::254``), IPv4-mapped IPv6 (``::ffff:0:0/96``),
    and IPv4-compatible IPv6 (``::/96``).
    """
    if isinstance(ip_or_str, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        ip_obj = ip_or_str
    elif isinstance(ip_or_str, str):
        if "%" in ip_or_str or any(ch.isspace() for ch in ip_or_str):
            raise BlockedAddressError(
                "SSRF_INVALID_IP", f"IP literal contains unsafe characters: {ip_or_str!r}"
            )
        try:
            ip_obj = ipaddress.ip_address(ip_or_str)
        except ValueError as exc:
            raise BlockedAddressError("SSRF_INVALID_IP", f"Invalid IP literal: {ip_or_str!r}") from exc
    else:
        raise BlockedAddressError("SSRF_INVALID_IP", f"Unsupported IP type: {type(ip_or_str).__name__}")

    if ip_obj in BLOCKED_METADATA_IPS:
        raise BlockedAddressError(
            "SSRF_METADATA_BLOCKED",
            f"Cloud metadata IP endpoint is blocked: {ip_obj}",
        )

    if isinstance(ip_obj, ipaddress.IPv6Address):
        if getattr(ip_obj, "scope_id", None):
            raise BlockedAddressError("SSRF_INVALID_IP", f"IPv6 zone ID is not allowed: {ip_obj}")
        if ip_obj.ipv4_mapped is not None or ip_obj in IPV4_MAPPED_NETWORK:
            raise BlockedAddressError(
                "SSRF_IPV4_MAPPED_IPV6",
                f"IPv4-mapped IPv6 addresses are blocked: {ip_obj}",
            )
        if ip_obj in IPV4_COMPATIBLE_NETWORK and ip_obj not in (
            ipaddress.IPv6Address("::"),
            ipaddress.IPv6Address("::1"),
        ):
            raise BlockedAddressError(
                "SSRF_IPV4_COMPATIBLE_IPV6",
                f"IPv4-compatible IPv6 addresses are blocked: {ip_obj}",
            )
        for net in BLOCKED_IPV6_NETWORKS:
            if ip_obj in net:
                raise BlockedAddressError(
                    "SSRF_BLOCKED_IP",
                    f"Non-public IPv6 address {ip_obj} falls within blocked network {net}",
                )
        if (
            not ip_obj.is_global
            or ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
            or ip_obj.is_site_local
        ):
            raise BlockedAddressError("SSRF_BLOCKED_IP", f"Non-public IPv6 address blocked: {ip_obj}")
        return ip_obj

    for net in BLOCKED_IPV4_NETWORKS:
        if ip_obj in net:
            raise BlockedAddressError(
                "SSRF_BLOCKED_IP",
                f"Non-public IPv4 address {ip_obj} falls within blocked network {net}",
            )
    if (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        raise BlockedAddressError("SSRF_BLOCKED_IP", f"Non-public IPv4 address blocked: {ip_obj}")
    return ip_obj


def _validate_url_characters(url: str) -> None:
    if not isinstance(url, str) or not url:
        raise URLValidationError("SSRF_EMPTY_URL", "URL must be a non-empty string")
    if len(url) > MAX_URL_LENGTH:
        raise URLValidationError(
            "SSRF_URL_TOO_LONG", f"URL exceeds maximum length of {MAX_URL_LENGTH} characters"
        )
    for ch in url:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or ch.isspace():
            raise URLValidationError(
                "SSRF_UNSAFE_URL_CHARS",
                "URL must not contain whitespace or control characters",
            )


def _parse_strict_port(raw_port: str, policy: EgressPolicy) -> int:
    if not raw_port or not raw_port.isascii() or not raw_port.isdigit():
        raise URLValidationError("SSRF_INVALID_PORT", f"Invalid port specification: {raw_port!r}")
    if raw_port.startswith("0"):
        raise URLValidationError(
            "SSRF_INVALID_PORT", f"Leading zeros are not allowed in port: {raw_port!r}"
        )
    port = int(raw_port)
    if isinstance(port, bool) or not isinstance(port, int) or port not in policy.allowed_ports:
        raise URLValidationError(
            "SSRF_BLOCKED_PORT",
            f"Port {port} is not allowed; permitted ports are {sorted(policy.allowed_ports)}",
        )
    return port


def _extract_authority(url: str, netloc: str, scheme: str, policy: EgressPolicy) -> tuple[str, int, bool]:
    """Extract raw host, validated port, and bracketed-IPv6 flag from authority."""
    scheme_sep = url.find("://")
    if scheme_sep == -1:
        raise URLValidationError("SSRF_INVALID_URL", "URL must contain '://'")
    after_scheme = url[scheme_sep + 3 :]
    authority_end = len(after_scheme)
    for delim in ("/", "?", "#"):
        idx = after_scheme.find(delim)
        if idx != -1 and idx < authority_end:
            authority_end = idx
    raw_authority = after_scheme[:authority_end]
    if "\\" in raw_authority or "\\" in url[:scheme_sep]:
        raise URLValidationError(
            "SSRF_PARSER_DIFFERENTIAL",
            "Backslashes are forbidden in URL scheme and authority",
        )
    if "@" in netloc or "@" in raw_authority:
        raise URLValidationError(
            "SSRF_CREDENTIALS_REJECTED",
            "Embedded credentials or '@' in URL authority are forbidden",
        )

    if netloc.startswith("["):
        closing = netloc.find("]")
        if closing == -1:
            raise URLValidationError("SSRF_INVALID_HOST", "Unclosed IPv6 bracket in URL authority")
        raw_host = netloc[1:closing]
        remainder = netloc[closing + 1 :]
        if not raw_host:
            raise URLValidationError("SSRF_INVALID_HOST", "Empty IPv6 literal in URL authority")
        if not remainder:
            port = 443 if scheme == "https" else 80
            if port not in policy.allowed_ports:
                raise URLValidationError("SSRF_BLOCKED_PORT", f"Default port {port} is blocked")
        elif remainder.startswith(":"):
            port = _parse_strict_port(remainder[1:], policy)
        else:
            raise URLValidationError("SSRF_INVALID_HOST", f"Malformed IPv6 authority: {netloc!r}")
        return raw_host, port, True

    if "[" in netloc or "]" in netloc:
        raise URLValidationError("SSRF_INVALID_HOST", "Unmatched brackets in URL authority")
    colon_count = netloc.count(":")
    if colon_count > 1:
        raise URLValidationError(
            "SSRF_INVALID_HOST", "IPv6 literals must be bracketed and extra colons are forbidden"
        )
    if colon_count == 1:
        raw_host, raw_port = netloc.split(":", 1)
        port = _parse_strict_port(raw_port, policy)
    else:
        raw_host = netloc
        port = 443 if scheme == "https" else 80
        if port not in policy.allowed_ports:
            raise URLValidationError("SSRF_BLOCKED_PORT", f"Default port {port} is blocked")

    if not raw_host:
        raise URLValidationError("SSRF_INVALID_HOST", "URL hostname must not be empty")
    if "%" in raw_host:
        raise URLValidationError(
            "SSRF_INVALID_HOST", "Percent-encoding is forbidden in hostname"
        )
    return raw_host, port, False


def _char_script(ch: str) -> str | None:
    if not ch.isalpha():
        return None
    name = unicodedata.name(ch, "")
    if not name:
        return "UNKNOWN"
    first = name.split(" ", 1)[0]
    if first in _CJK_JAPANESE_SCRIPTS:
        return "JAPANESE_CJK"
    return first


def _validate_unicode_label(label: str) -> None:
    if not label:
        raise URLValidationError("SSRF_IDN_INVALID", "Empty IDN label is not allowed")
    scripts: set[str] = set()
    alpha_chars: list[str] = []
    for ch in label:
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp", "Zs"):
            raise URLValidationError(
                "SSRF_IDN_UNSAFE_CHAR",
                f"Disallowed control/format/whitespace character U+{ord(ch):04X} in IDN label",
            )
        script = _char_script(ch)
        if script is not None:
            scripts.add(script)
            alpha_chars.append(ch)

    if len(scripts) > 1:
        raise URLValidationError(
            "SSRF_IDN_HOMOGRAPH",
            f"Mixed-script IDN label rejected ({sorted(scripts)}): {label!r}",
        )
    if alpha_chars and scripts.issubset({"CYRILLIC", "GREEK"}):
        if all(ch in _CONFUSABLE_NON_LATIN_CHARS for ch in alpha_chars):
            raise URLValidationError(
                "SSRF_IDN_HOMOGRAPH",
                f"Whole-label confusable homograph rejected: {label!r}",
            )


def _normalize_idn_host(raw_host: str, *, allow_idn: bool) -> tuple[str, str, bool]:
    """Explicitly validate and canonicalize IDN/punycode hostnames to (ascii, unicode, is_idn)."""
    if raw_host.startswith(".") or ".." in raw_host:
        raise URLValidationError("SSRF_INVALID_HOST", f"Malformed dots in hostname: {raw_host!r}")
    has_trailing_dot = raw_host.endswith(".")
    host = raw_host[:-1] if has_trailing_dot else raw_host
    if not host:
        raise URLValidationError("SSRF_INVALID_HOST", "Hostname must not be empty")

    for ch in host:
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp", "Zs"):
            raise URLValidationError(
                "SSRF_IDN_UNSAFE_CHAR",
                f"Disallowed control/format/whitespace character U+{ord(ch):04X} in host",
            )

    if host.isascii():
        lower_host = host.lower()
        labels = lower_host.split(".")
        if not any(lbl.startswith("xn--") for lbl in labels):
            return lower_host, lower_host, False
        if not allow_idn:
            raise URLValidationError(
                "SSRF_IDN_REJECTED", f"Punycode/IDN hostnames are disallowed by policy: {lower_host!r}"
            )
        unicode_labels: list[str] = []
        for lbl in labels:
            if not lbl.startswith("xn--"):
                unicode_labels.append(lbl)
                continue
            try:
                decoded = lbl.encode("ascii").decode("idna")
                reencoded = decoded.encode("idna").decode("ascii").lower()
            except UnicodeError as exc:
                raise URLValidationError(
                    "SSRF_IDN_INVALID_PUNYCODE", f"Invalid punycode label {lbl!r}"
                ) from exc
            if reencoded != lbl or decoded.isascii():
                raise URLValidationError(
                    "SSRF_IDN_INVALID_PUNYCODE",
                    f"Non-canonical punycode label {lbl!r}",
                )
            nfkc = unicodedata.normalize("NFKC", decoded)
            if any(c in _URL_UNSAFE_DELIMS for c in nfkc) or nfkc.isascii():
                raise URLValidationError(
                    "SSRF_IDN_CONFUSABLE",
                    f"Compatibility-confusable punycode label rejected: {lbl!r}",
                )
            _validate_unicode_label(decoded)
            unicode_labels.append(decoded)
        return lower_host, ".".join(unicode_labels), True

    if not allow_idn:
        raise URLValidationError(
            "SSRF_IDN_REJECTED", f"Non-ASCII IDN hostnames are disallowed by policy: {host!r}"
        )

    nfkc_full = unicodedata.normalize("NFKC", host)
    if any(ch in _URL_UNSAFE_DELIMS for ch in nfkc_full):
        raise URLValidationError(
            "SSRF_IDN_CONFUSABLE",
            "IDN host normalizes under NFKC to unsafe URL delimiters",
        )
    if nfkc_full.isascii():
        raise URLValidationError(
            "SSRF_IDN_CONFUSABLE",
            f"Compatibility Unicode characters spoofing ASCII host rejected: {host!r}",
        )

    raw_labels = host.split(".")
    ascii_labels: list[str] = []
    unicode_labels = []
    for lbl in raw_labels:
        if not lbl:
            raise URLValidationError("SSRF_INVALID_HOST", f"Empty label in hostname: {host!r}")
        if lbl.isascii():
            lower_lbl = lbl.lower()
            if lower_lbl.startswith("xn--"):
                # Validate embedded punycode label consistently
                sub_ascii, sub_uni, _ = _normalize_idn_host(lower_lbl, allow_idn=allow_idn)
                ascii_labels.append(sub_ascii)
                unicode_labels.append(sub_uni)
            else:
                ascii_labels.append(lower_lbl)
                unicode_labels.append(lower_lbl)
            continue

        _validate_unicode_label(lbl)
        try:
            ascii_lbl = lbl.encode("idna").decode("ascii").lower()
            roundtrip = ascii_lbl.encode("ascii").decode("idna")
        except UnicodeError as exc:
            raise URLValidationError(
                "SSRF_IDN_INVALID", f"Invalid IDNA hostname label {lbl!r}"
            ) from exc
        if "." in ascii_lbl:
            raise URLValidationError(
                "SSRF_IDN_CONFUSABLE",
                f"IDNA label {lbl!r} expands to dot-separated labels ({ascii_lbl!r})",
            )
        if len(ascii_lbl) > 63 or not roundtrip:
            raise URLValidationError("SSRF_IDN_INVALID", f"Invalid IDNA label length: {lbl!r}")
        ascii_labels.append(ascii_lbl)
        unicode_labels.append(roundtrip)

    ascii_host = ".".join(ascii_labels)
    if len(ascii_host) > 253:
        raise URLValidationError("SSRF_INVALID_HOST", "Hostname exceeds 253 octets")
    return ascii_host, ".".join(unicode_labels), True


def _check_ipv4_or_alternative_literal(
    ascii_host: str, *, had_trailing_dot: bool
) -> ipaddress.IPv4Address | None:
    """Detect canonical IPv4 literals and reject 0x/decimal/octal/shorthand IPv4 forms."""
    parts = ascii_host.split(".")
    if 1 <= len(parts) <= 4 and all(_NUMERIC_IP_PART_RE.match(p) for p in parts):
        is_canonical = (
            not had_trailing_dot
            and len(parts) == 4
            and all(_CANONICAL_OCTET_RE.match(p) and 0 <= int(p) <= 255 for p in parts)
        )
        if not is_canonical:
            raise URLValidationError(
                "SSRF_ALTERNATIVE_IP_REPRESENTATION",
                f"Alternative IP representation (hex/decimal/octal/shorthand) blocked: {ascii_host!r}",
            )
        return validate_ip_address(ipaddress.IPv4Address(ascii_host))  # type: ignore[return-value]
    return None


def _validate_hostname_syntax_and_blocklist(ascii_host: str) -> None:
    if ascii_host in BLOCKED_METADATA_HOSTS or ascii_host.endswith(".metadata.google.internal") or ascii_host.endswith(".metadata.goog"):
        raise BlockedHostError(
            "SSRF_METADATA_BLOCKED",
            f"Cloud metadata hostname is blocked: {ascii_host!r}",
        )
    if ascii_host in BLOCKED_LOCALHOST_NAMES or ascii_host.endswith(".localhost"):
        raise BlockedHostError(
            "SSRF_LOCALHOST_BLOCKED",
            f"Localhost hostname is blocked: {ascii_host!r}",
        )
    for suffix in BLOCKED_HOST_SUFFIXES:
        if ascii_host.endswith(suffix):
            raise BlockedHostError(
                "SSRF_INTERNAL_HOST_BLOCKED",
                f"Internal/special-use hostname suffix {suffix!r} is blocked: {ascii_host!r}",
            )
    if "." not in ascii_host:
        raise BlockedHostError(
            "SSRF_SINGLE_LABEL_HOST_BLOCKED",
            f"Single-label hostname without public domain dot is blocked: {ascii_host!r}",
        )
    if len(ascii_host) > 253:
        raise URLValidationError("SSRF_INVALID_HOST", "Hostname exceeds 253 characters")
    labels = ascii_host.split(".")
    for lbl in labels:
        if not _DNS_LABEL_RE.match(lbl):
            raise URLValidationError(
                "SSRF_INVALID_HOST", f"Invalid DNS label {lbl!r} in host {ascii_host!r}"
            )


def validate_url(url: str, *, policy: EgressPolicy = DEFAULT_POLICY) -> ValidatedURL:
    """Validate and canonicalize an outbound HTTP(S) URL per SEC-03."""
    _validate_url_characters(url)
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in policy.allowed_schemes:
        raise URLValidationError(
            "SSRF_BLOCKED_SCHEME",
            f"Scheme {scheme!r} is not allowed; permitted schemes are {sorted(policy.allowed_schemes)}",
        )
    if not parsed.netloc:
        raise URLValidationError("SSRF_MISSING_HOST", "URL must include a non-empty host")
    if parsed.username is not None or parsed.password is not None:
        raise URLValidationError(
            "SSRF_CREDENTIALS_REJECTED", "URL credentials are forbidden"
        )

    raw_host, port, is_bracketed_ipv6 = _extract_authority(url, parsed.netloc, scheme, policy)

    if is_bracketed_ipv6:
        if "%" in raw_host:
            raise BlockedAddressError(
                "SSRF_INVALID_IP", f"IPv6 zone ID is not allowed: {raw_host!r}"
            )
        try:
            ipv6_obj = ipaddress.IPv6Address(raw_host)
        except ValueError as exc:
            raise URLValidationError(
                "SSRF_INVALID_HOST", f"Invalid IPv6 literal: {raw_host!r}"
            ) from exc
        validated_ip = validate_ip_address(ipv6_obj)
        canonical_host = str(validated_ip)
        normalized_netloc = (
            f"[{canonical_host}]"
            if (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
            else f"[{canonical_host}]:{port}"
        )
        normalized_url = urlunsplit(
            (scheme, normalized_netloc, parsed.path or "/", parsed.query, "")
        )
        return ValidatedURL(
            original_url=url,
            normalized_url=normalized_url,
            scheme=scheme,
            host=canonical_host,
            unicode_host=canonical_host,
            port=port,
            is_ip_literal=True,
            ip_address=validated_ip,
            is_idn=False,
        )

    had_trailing_dot = raw_host.endswith(".")
    ascii_host, unicode_host, is_idn = _normalize_idn_host(
        raw_host, allow_idn=policy.allow_idn
    )
    ipv4_obj = _check_ipv4_or_alternative_literal(
        ascii_host, had_trailing_dot=had_trailing_dot
    )

    if ipv4_obj is not None:
        normalized_netloc = (
            ascii_host
            if (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
            else f"{ascii_host}:{port}"
        )
        normalized_url = urlunsplit(
            (scheme, normalized_netloc, parsed.path or "/", parsed.query, "")
        )
        return ValidatedURL(
            original_url=url,
            normalized_url=normalized_url,
            scheme=scheme,
            host=ascii_host,
            unicode_host=ascii_host,
            port=port,
            is_ip_literal=True,
            ip_address=ipv4_obj,
            is_idn=False,
        )

    _validate_hostname_syntax_and_blocklist(ascii_host)
    normalized_netloc = (
        ascii_host
        if (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
        else f"{ascii_host}:{port}"
    )
    normalized_url = urlunsplit(
        (scheme, normalized_netloc, parsed.path or "/", parsed.query, "")
    )
    return ValidatedURL(
        original_url=url,
        normalized_url=normalized_url,
        scheme=scheme,
        host=ascii_host,
        unicode_host=unicode_host,
        port=port,
        is_ip_literal=False,
        ip_address=None,
        is_idn=is_idn,
    )


def _default_getaddrinfo_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos if info[4]]


def _invoke_resolver(resolver: Callable[..., Iterable[Any]], host: str, port: int) -> Iterable[Any]:
    sig = inspect.signature(resolver)
    positional = [
        p
        for p in sig.parameters.values()
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
    if has_varargs or len(positional) >= 2:
        return resolver(host, port)
    return resolver(host)


def _extract_resolved_ip_token(entry: Any) -> str | ipaddress.IPv4Address | ipaddress.IPv6Address:
    if isinstance(entry, (ipaddress.IPv4Address, ipaddress.IPv6Address, str)):
        return entry
    if isinstance(entry, tuple) and len(entry) >= 5 and isinstance(entry[4], tuple) and entry[4]:
        return str(entry[4][0])
    raise DNSValidationError(
        "SSRF_DNS_INVALID_RECORD",
        f"Unsupported DNS resolver record format: {entry!r}",
    )


def resolve_and_validate(
    host: str,
    port: int = 443,
    *,
    resolver: Callable[..., Iterable[Any]] | None = None,
    policy: EgressPolicy = DEFAULT_POLICY,
) -> DNSResolutionResult:
    """Resolve ``host`` (via injectable ``resolver``) and require ALL A/AAAA IPs be public.

    DNS Rebinding Note:
        Validating DNS here is only half of SEC-03 defense. Callers MUST pin
        the outbound socket connection to an IP in ``result.pinned_ips`` without
        performing a second DNS lookup (see ``DNS_REBINDING_NOTE``).
    """
    if isinstance(port, bool) or not isinstance(port, int) or port not in policy.allowed_ports:
        raise URLValidationError(
            "SSRF_BLOCKED_PORT",
            f"Port {port} is not allowed; permitted ports are {sorted(policy.allowed_ports)}",
        )
    if not isinstance(host, str) or not host or any(ch.isspace() for ch in host):
        raise URLValidationError("SSRF_INVALID_HOST", "Host must be a non-empty string without whitespace")

    stripped = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    if "%" in stripped:
        raise BlockedAddressError("SSRF_INVALID_IP", f"Zone ID is forbidden in host: {host!r}")

    # Direct IPv6 literal?
    try:
        ipv6_literal = ipaddress.IPv6Address(stripped)
    except ValueError:
        ipv6_literal = None
    if ipv6_literal is not None:
        validated = validate_ip_address(ipv6_literal)
        return DNSResolutionResult(
            host=str(validated),
            port=port,
            pinned_ips=(validated,),
            sni_host=str(validated),
        )

    had_trailing_dot = stripped.endswith(".")
    ascii_host, _, _ = _normalize_idn_host(stripped, allow_idn=policy.allow_idn)
    ipv4_literal = _check_ipv4_or_alternative_literal(
        ascii_host, had_trailing_dot=had_trailing_dot
    )
    if ipv4_literal is not None:
        return DNSResolutionResult(
            host=ascii_host,
            port=port,
            pinned_ips=(ipv4_literal,),
            sni_host=ascii_host,
        )

    _validate_hostname_syntax_and_blocklist(ascii_host)

    active_resolver = resolver if resolver is not None else _default_getaddrinfo_resolver
    try:
        raw_records = list(_invoke_resolver(active_resolver, ascii_host, port))
    except EgressPolicyError:
        raise
    except Exception as exc:
        raise DNSValidationError(
            "SSRF_DNS_RESOLUTION_FAILED",
            f"DNS resolution failed for {ascii_host!r}: {exc}",
        ) from exc

    if not raw_records:
        raise DNSValidationError(
            "SSRF_DNS_EMPTY",
            f"DNS resolution returned zero addresses for {ascii_host!r}",
        )

    validated_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    seen: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    for record in raw_records:
        token = _extract_resolved_ip_token(record)
        if isinstance(token, str):
            # Also reject alternative IP strings returned by buggy/custom resolvers.
            if "%" in token:
                raise BlockedAddressError("SSRF_INVALID_IP", f"Zone ID in resolved IP: {token!r}")
            try:
                parsed_ip = ipaddress.ip_address(token)
            except ValueError as exc:
                raise DNSValidationError(
                    "SSRF_DNS_INVALID_RECORD",
                    f"Resolved address {token!r} is not a valid IP literal",
                ) from exc
        else:
            parsed_ip = token

        checked_ip = validate_ip_address(parsed_ip)
        if checked_ip not in seen:
            seen.add(checked_ip)
            validated_ips.append(checked_ip)

    return DNSResolutionResult(
        host=ascii_host,
        port=port,
        pinned_ips=tuple(validated_ips),
        sni_host=ascii_host,
    )


def validate_redirect_target(
    current_url: str | ValidatedURL,
    location: str,
    *,
    hop_number: int,
    policy: EgressPolicy = DEFAULT_POLICY,
) -> RedirectHopResult:
    """Validate redirect syntax and policy without resolving DNS.

    This is only for callers that delegate DNS resolution and pinned-IP dialing to
    the isolated egress proxy. The default :func:`validate_redirect_hop` remains
    DNS-validating and must be used whenever the caller opens the destination
    socket itself.
    """
    if isinstance(hop_number, bool) or not isinstance(hop_number, int):
        raise RedirectValidationError(
            "SSRF_INVALID_REDIRECT_HOP", "Redirect hop_number must be an integer"
        )
    if hop_number < 1:
        raise RedirectValidationError(
            "SSRF_INVALID_REDIRECT_HOP", "Redirect hop_number must be >= 1"
        )
    if hop_number > policy.max_redirects:
        raise RedirectValidationError(
            "SSRF_REDIRECT_LIMIT_EXCEEDED",
            f"Redirect hop {hop_number} exceeds max_redirects={policy.max_redirects}",
        )
    _validate_url_characters(location)

    previous = (
        current_url
        if isinstance(current_url, ValidatedURL)
        else validate_url(current_url, policy=policy)
    )
    target_url = urljoin(previous.normalized_url, location)
    next_validated = validate_url(target_url, policy=policy)

    if previous.scheme == "https" and next_validated.scheme == "http":
        raise RedirectValidationError(
            "SSRF_HTTPS_DOWNGRADE",
            f"Redirect downgrade from HTTPS ({previous.normalized_url}) to HTTP ({next_validated.normalized_url}) is forbidden",
        )

    return RedirectHopResult(
        hop_number=hop_number,
        validated_url=next_validated,
        dns_result=None,
    )


def validate_redirect_hop(
    current_url: str | ValidatedURL,
    location: str,
    *,
    hop_number: int,
    resolver: Callable[..., Iterable[Any]] | None = None,
    policy: EgressPolicy = DEFAULT_POLICY,
) -> RedirectHopResult:
    """Validate a redirect hop and require DNS validation for its destination."""
    hop = validate_redirect_target(
        current_url,
        location,
        hop_number=hop_number,
        policy=policy,
    )
    dns_result = resolve_and_validate(
        hop.validated_url.host,
        hop.validated_url.port,
        resolver=resolver,
        policy=policy,
    )
    return RedirectHopResult(
        hop_number=hop.hop_number,
        validated_url=hop.validated_url,
        dns_result=dns_result,
    )


def validate_redirect_chain(
    initial_url: str,
    redirect_locations: Iterable[str],
    *,
    resolver: Callable[..., Iterable[Any]] | None = None,
    policy: EgressPolicy = DEFAULT_POLICY,
) -> tuple[RedirectHopResult, ...]:
    """Validate an entire redirect chain starting at ``initial_url`` (max 3 redirects)."""
    initial_validated = validate_url(initial_url, policy=policy)
    initial_dns = resolve_and_validate(
        initial_validated.host,
        initial_validated.port,
        resolver=resolver,
        policy=policy,
    )
    hops: list[RedirectHopResult] = [
        RedirectHopResult(
            hop_number=0,
            validated_url=initial_validated,
            dns_result=initial_dns,
        )
    ]

    current = initial_validated
    for idx, location in enumerate(redirect_locations, start=1):
        hop = validate_redirect_hop(
            current,
            location,
            hop_number=idx,
            resolver=resolver,
            policy=policy,
        )
        hops.append(hop)
        current = hop.validated_url

    return tuple(hops)


def validate_content_type(
    content_type: str | None, *, policy: EgressPolicy = DEFAULT_POLICY
) -> str:
    """Validate that Content-Type media type is in the strict allowlist."""
    if not isinstance(content_type, str) or not content_type.strip():
        raise ResponseValidationError(
            "EGRESS_MISSING_MIME", "Missing or empty Content-Type header"
        )
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in content_type):
        raise ResponseValidationError(
            "EGRESS_INVALID_MIME", "Control characters are forbidden in Content-Type"
        )
    media_type = content_type.split(";", 1)[0].strip().lower()
    if not _MEDIA_TYPE_RE.match(media_type):
        raise ResponseValidationError(
            "EGRESS_INVALID_MIME", f"Malformed Content-Type media type: {content_type!r}"
        )
    if media_type not in policy.allowed_content_types:
        raise ResponseValidationError(
            "EGRESS_DISALLOWED_MIME",
            f"Content-Type {media_type!r} is not allowed; permitted types: {sorted(policy.allowed_content_types)}",
        )
    return media_type


def validate_content_length(
    content_length: int | str | None, *, policy: EgressPolicy = DEFAULT_POLICY
) -> int | None:
    """Validate an optional Content-Length against ``max_response_bytes`` (2 MiB)."""
    if content_length is None:
        return None
    if isinstance(content_length, bool):
        raise ResponseValidationError(
            "EGRESS_INVALID_CONTENT_LENGTH", "Boolean is not a valid Content-Length"
        )
    if isinstance(content_length, str):
        stripped = content_length.strip()
        if not stripped or not stripped.isascii() or not stripped.isdigit():
            raise ResponseValidationError(
                "EGRESS_INVALID_CONTENT_LENGTH",
                f"Invalid Content-Length header: {content_length!r}",
            )
        length = int(stripped)
    elif isinstance(content_length, int):
        length = content_length
    else:
        raise ResponseValidationError(
            "EGRESS_INVALID_CONTENT_LENGTH",
            f"Unsupported Content-Length type: {type(content_length).__name__}",
        )

    if length < 0:
        raise ResponseValidationError(
            "EGRESS_INVALID_CONTENT_LENGTH", "Content-Length must be non-negative"
        )
    if length > policy.max_response_bytes:
        raise ResponseValidationError(
            "EGRESS_CONTENT_LENGTH_EXCEEDED",
            f"Content-Length {length} exceeds max_response_bytes={policy.max_response_bytes}",
        )
    return length


def validate_content_encoding(content_encoding: str | None) -> str:
    """Validate Content-Encoding is a single supported encoding (no stacked bombs)."""
    if content_encoding is None or not content_encoding.strip():
        return "identity"
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in content_encoding):
        raise ResponseValidationError(
            "EGRESS_INVALID_ENCODING", "Control characters in Content-Encoding"
        )
    parts = [p.strip().lower() for p in content_encoding.split(",") if p.strip()]
    if len(parts) != 1 or parts[0] not in ALLOWED_CONTENT_ENCODINGS:
        raise ResponseValidationError(
            "EGRESS_DISALLOWED_ENCODING",
            f"Unsupported or multi-layer Content-Encoding: {content_encoding!r}",
        )
    return parts[0]


def validate_response_limits(
    *,
    content_type: str | None,
    content_length: int | str | None = None,
    content_encoding: str | None = None,
    compressed_size: int | None = None,
    decompressed_size: int | None = None,
    elapsed_seconds: float | None = None,
    policy: EgressPolicy = DEFAULT_POLICY,
) -> ResponseLimitsResult:
    """Validate response MIME type, Content-Length, size caps (2 MiB), ratio (10:1), and timeout (15s)."""
    if elapsed_seconds is not None:
        if isinstance(elapsed_seconds, bool) or not isinstance(elapsed_seconds, (int, float)):
            raise ResponseValidationError(
                "EGRESS_INVALID_ELAPSED", "elapsed_seconds must be a finite number"
            )
        if not math.isfinite(elapsed_seconds):
            raise ResponseValidationError(
                "EGRESS_INVALID_ELAPSED",
                "elapsed_seconds must be finite (not NaN or inf)",
            )
        if elapsed_seconds < 0:
            raise ResponseValidationError(
                "EGRESS_INVALID_ELAPSED", "elapsed_seconds must be non-negative"
            )
        if elapsed_seconds > policy.request_timeout_seconds:
            raise ResponseValidationError(
                "EGRESS_TIMEOUT_EXCEEDED",
                f"Elapsed time {elapsed_seconds}s exceeds request_timeout_seconds={policy.request_timeout_seconds}s",
            )

    normalized_mime = validate_content_type(content_type, policy=policy)
    parsed_length = validate_content_length(content_length, policy=policy)
    normalized_encoding = validate_content_encoding(content_encoding)

    if compressed_size is not None:
        if isinstance(compressed_size, bool) or not isinstance(compressed_size, int):
            raise ResponseValidationError(
                "EGRESS_INVALID_SIZE", "compressed_size must be an integer"
            )
        if compressed_size < 0:
            raise ResponseValidationError(
                "EGRESS_INVALID_SIZE", "compressed_size must be non-negative"
            )
        if compressed_size > policy.max_response_bytes:
            raise ResponseValidationError(
                "EGRESS_RESPONSE_TOO_LARGE",
                f"Compressed body {compressed_size} bytes exceeds max_response_bytes={policy.max_response_bytes}",
            )

    if decompressed_size is not None:
        if isinstance(decompressed_size, bool) or not isinstance(decompressed_size, int):
            raise ResponseValidationError(
                "EGRESS_INVALID_SIZE", "decompressed_size must be an integer"
            )
        if decompressed_size < 0:
            raise ResponseValidationError(
                "EGRESS_INVALID_SIZE", "decompressed_size must be non-negative"
            )
        if decompressed_size > policy.max_response_bytes:
            raise ResponseValidationError(
                "EGRESS_DECOMPRESSED_TOO_LARGE",
                f"Decompressed body {decompressed_size} bytes exceeds max_response_bytes={policy.max_response_bytes}",
            )
        if compressed_size is not None:
            if compressed_size == 0 and decompressed_size > 0:
                raise ResponseValidationError(
                    "EGRESS_DECOMPRESSION_BOMB",
                    "Non-empty decompressed output from zero compressed bytes",
                )
            if (
                compressed_size > 0
                and decompressed_size > compressed_size * policy.max_decompression_ratio
            ):
                raise ResponseValidationError(
                    "EGRESS_DECOMPRESSION_BOMB",
                    f"Decompression ratio {decompressed_size / compressed_size:.2f}:1 exceeds "
                    f"max_decompression_ratio={policy.max_decompression_ratio}:1",
                )

    return ResponseLimitsResult(
        content_type=normalized_mime,
        content_length=parsed_length,
        content_encoding=normalized_encoding,
        compressed_size=compressed_size,
        decompressed_size=decompressed_size,
    )


def validate_response_headers(
    headers: Mapping[str, str] | Iterable[tuple[str, str]],
    *,
    policy: EgressPolicy = DEFAULT_POLICY,
) -> ResponseLimitsResult:
    """Validate HTTP response headers before reading body chunks."""
    items = list(headers.items()) if isinstance(headers, Mapping) else list(headers)
    collected: dict[str, list[str]] = {}
    for name, value in items:
        key = name.strip().lower()
        collected.setdefault(key, []).append(value)

    ct_values = collected.get("content-type", [])
    if len(ct_values) > 1:
        raise ResponseValidationError(
            "EGRESS_AMBIGUOUS_MIME", "Multiple Content-Type headers are forbidden"
        )
    cl_values = collected.get("content-length", [])
    if len(cl_values) > 1:
        raise ResponseValidationError(
            "EGRESS_AMBIGUOUS_CONTENT_LENGTH",
            "Multiple Content-Length headers are forbidden",
        )
    ce_values = collected.get("content-encoding", [])
    if len(ce_values) > 1:
        raise ResponseValidationError(
            "EGRESS_DISALLOWED_ENCODING",
            "Multiple Content-Encoding headers are forbidden",
        )

    return validate_response_limits(
        content_type=ct_values[0] if ct_values else None,
        content_length=cl_values[0] if cl_values else None,
        content_encoding=ce_values[0] if ce_values else None,
        policy=policy,
    )


def decompress_with_limit(
    payload: bytes | Iterable[bytes],
    *,
    content_type: str,
    content_encoding: str = "identity",
    content_length: int | str | None = None,
    policy: EgressPolicy = DEFAULT_POLICY,
) -> bytes:
    """Stream-decompress ``payload`` in pure stdlib enforcing 2 MiB and 10:1 ratio caps.

    Aborts immediately if wire bytes exceed ``max_response_bytes``, decompressed
    output exceeds ``max_response_bytes`` (even mid-chunk via ``max_length``),
    or decompressed/compressed ratio exceeds ``max_decompression_ratio``.
    """
    header_limits = validate_response_limits(
        content_type=content_type,
        content_length=content_length,
        content_encoding=content_encoding,
        policy=policy,
    )
    expected_length = header_limits.content_length
    encoding = header_limits.content_encoding
    chunks: Iterable[bytes] = (payload,) if isinstance(payload, (bytes, bytearray)) else payload

    if encoding == "identity":
        out = bytearray()
        total = 0
        for chunk in chunks:
            total += len(chunk)
            if total > policy.max_response_bytes:
                raise ResponseValidationError(
                    "EGRESS_RESPONSE_TOO_LARGE",
                    f"Response body exceeded max_response_bytes={policy.max_response_bytes}",
                )
            if expected_length is not None and total > expected_length:
                raise ResponseValidationError(
                    "EGRESS_CONTENT_LENGTH_MISMATCH",
                    f"Actual body size {total} bytes exceeds Content-Length {expected_length}",
                )
            out.extend(chunk)
        if expected_length is not None and total != expected_length:
            raise ResponseValidationError(
                "EGRESS_CONTENT_LENGTH_MISMATCH",
                f"Actual body size {total} bytes does not match Content-Length {expected_length}",
            )
        validate_response_limits(
            content_type=content_type,
            content_length=content_length,
            content_encoding=encoding,
            compressed_size=total,
            decompressed_size=total,
            policy=policy,
        )
        return bytes(out)

    wbits = 16 + zlib.MAX_WBITS if encoding in ("gzip", "x-gzip") else zlib.MAX_WBITS
    try:
        decomp = zlib.decompressobj(wbits)
    except zlib.error as exc:
        raise ResponseValidationError(
            "EGRESS_DECOMPRESSION_ERROR", f"Failed to initialize decompressor: {exc}"
        ) from exc

    compressed_total = 0
    decompressed_out = bytearray()
    for chunk in chunks:
        if not chunk:
            continue
        compressed_total += len(chunk)
        if compressed_total > policy.max_response_bytes:
            raise ResponseValidationError(
                "EGRESS_RESPONSE_TOO_LARGE",
                f"Compressed body exceeded max_response_bytes={policy.max_response_bytes}",
            )
        if expected_length is not None and compressed_total > expected_length:
            raise ResponseValidationError(
                "EGRESS_CONTENT_LENGTH_MISMATCH",
                f"Actual compressed body size {compressed_total} bytes exceeds Content-Length {expected_length}",
            )
        remaining = policy.max_response_bytes - len(decompressed_out)
        try:
            piece = decomp.decompress(chunk, max_length=remaining + 1)
        except zlib.error as exc:
            if encoding == "deflate" and compressed_total == len(chunk):
                # Fallback to raw deflate stream (RFC 1951) when no zlib header
                try:
                    decomp = zlib.decompressobj(-zlib.MAX_WBITS)
                    piece = decomp.decompress(chunk, max_length=remaining + 1)
                except zlib.error as raw_exc:
                    raise ResponseValidationError(
                        "EGRESS_DECOMPRESSION_ERROR",
                        f"Malformed compressed payload: {raw_exc}",
                    ) from raw_exc
            else:
                raise ResponseValidationError(
                    "EGRESS_DECOMPRESSION_ERROR", f"Malformed compressed payload: {exc}"
                ) from exc

        decompressed_out.extend(piece)
        if len(decompressed_out) > policy.max_response_bytes or decomp.unconsumed_tail:
            raise ResponseValidationError(
                "EGRESS_DECOMPRESSED_TOO_LARGE",
                f"Decompressed payload exceeded max_response_bytes={policy.max_response_bytes}",
            )
        if decomp.unused_data:
            raise ResponseValidationError(
                "EGRESS_DECOMPRESSION_ERROR",
                "Trailing data or multi-member stream after end of compressed stream is forbidden",
            )

    if compressed_total == 0:
        raise ResponseValidationError(
            "EGRESS_DECOMPRESSION_ERROR",
            f"Empty payload is invalid for Content-Encoding {encoding!r}",
        )

    remaining = policy.max_response_bytes - len(decompressed_out)
    try:
        tail = decomp.flush(remaining + 1)
    except zlib.error as exc:
        raise ResponseValidationError(
            "EGRESS_DECOMPRESSION_ERROR", f"Malformed compressed trailer: {exc}"
        ) from exc
    if len(decompressed_out) + len(tail) > policy.max_response_bytes:
        raise ResponseValidationError(
            "EGRESS_DECOMPRESSED_TOO_LARGE",
            f"Decompressed payload exceeded max_response_bytes={policy.max_response_bytes}",
        )
    decompressed_out.extend(tail)

    if decomp.unused_data:
        raise ResponseValidationError(
            "EGRESS_DECOMPRESSION_ERROR",
            "Trailing data or multi-member stream after end of compressed stream is forbidden",
        )
    if not decomp.eof:
        raise ResponseValidationError(
            "EGRESS_DECOMPRESSION_ERROR",
            "Truncated or incomplete compressed stream (missing EOF)",
        )
    if expected_length is not None and compressed_total != expected_length:
        raise ResponseValidationError(
            "EGRESS_CONTENT_LENGTH_MISMATCH",
            f"Actual compressed body size {compressed_total} bytes does not match Content-Length {expected_length}",
        )

    decompressed_total = len(decompressed_out)
    validate_response_limits(
        content_type=content_type,
        content_length=content_length,
        content_encoding=encoding,
        compressed_size=compressed_total,
        decompressed_size=decompressed_total,
        policy=policy,
    )
    return bytes(decompressed_out)
