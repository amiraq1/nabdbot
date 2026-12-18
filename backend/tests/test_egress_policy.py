"""Pure Python stdlib unit tests for PR-4 egress/SSRF protection (SEC-03).

Covers PRD-v1.3.md (SEC-03, TC-SEC-09..15, TC-SEC-38) and config/timings.json
without any third-party dependencies or outbound network calls.
"""

from __future__ import annotations

import ast
import gzip
import hashlib
import ipaddress
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
import zlib

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.egress import (  # noqa: E402
    ALLOWED_CONTENT_TYPES,
    DEFAULT_MAX_DECOMPRESSION_RATIO,
    DEFAULT_MAX_REDIRECTS,
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_REQUEST_TIMEOUT_SECONDS,
    DNS_REBINDING_NOTE,
    BlockedAddressError,
    BlockedHostError,
    DNSValidationError,
    EgressPolicy,
    RedirectValidationError,
    ResponseValidationError,
    URLValidationError,
    decompress_with_limit,
    load_egress_policy,
    resolve_and_validate,
    validate_ip_address,
    validate_redirect_chain,
    validate_redirect_hop,
    validate_response_headers,
    validate_response_limits,
    validate_url,
)


class TestStdlibAndTimingsContract(unittest.TestCase):
    def test_egress_module_uses_pure_stdlib_only(self) -> None:
        stdlib_names = sys.stdlib_module_names
        egress_dir = BACKEND_DIR / "app" / "egress"
        py_files = sorted(egress_dir.glob("*.py"))
        self.assertGreaterEqual(len(py_files), 2)
        for py_file in py_files:
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertIn(
                            root,
                            stdlib_names | {"app"},
                            f"Non-stdlib import {alias.name!r} in {py_file}",
                        )
                elif isinstance(node, ast.ImportFrom):
                    if node.level == 0 and node.module:
                        root = node.module.split(".")[0]
                        self.assertIn(
                            root,
                            stdlib_names | {"app"},
                            f"Non-stdlib import {node.module!r} in {py_file}",
                        )

    def test_load_egress_policy_matches_timings_json(self) -> None:
        policy = load_egress_policy(REPO_ROOT / "config" / "timings.json")
        self.assertEqual(policy.request_timeout_seconds, 15)
        self.assertEqual(policy.max_redirects, 3)
        self.assertEqual(policy.max_response_bytes, 2 * 1024 * 1024)
        self.assertEqual(policy.max_decompression_ratio, 10)
        self.assertEqual(policy.allowed_ports, frozenset({80, 443}))
        self.assertEqual(DEFAULT_REQUEST_TIMEOUT_SECONDS, 15)
        self.assertEqual(DEFAULT_MAX_REDIRECTS, 3)
        self.assertEqual(DEFAULT_MAX_RESPONSE_BYTES, 2097152)
        self.assertEqual(DEFAULT_MAX_DECOMPRESSION_RATIO, 10)

    def test_invalid_policy_bounds_rejected(self) -> None:
        with self.assertRaises(ValueError):
            EgressPolicy(max_redirects=4)
        with self.assertRaises(ValueError):
            EgressPolicy(max_response_bytes=3 * 1024 * 1024)
        with self.assertRaises(ValueError):
            EgressPolicy(allowed_ports=frozenset({8080}))
        with self.assertRaises(ValueError):
            EgressPolicy(request_timeout_seconds=60)

    def test_egress_policy_strict_types_and_content_types_subset(self) -> None:
        # Valid subset of the 4 allowed content types succeeds and restricts MIME check
        json_only = EgressPolicy(allowed_content_types=frozenset({"application/json"}))
        self.assertEqual(json_only.allowed_content_types, frozenset({"application/json"}))
        with self.assertRaises(ResponseValidationError):
            validate_response_limits(content_type="text/html", policy=json_only)

        # Disallowed, empty, non-set, or non-canonical allowed_content_types rejected
        for bad_types in [
            frozenset({"application/octet-stream"}),
            frozenset({"text/html", "image/svg+xml"}),
            frozenset(),
            frozenset({"Text/HTML"}),
            ["text/html"],
        ]:
            with self.subTest(bad_types=bad_types):
                with self.assertRaises(ValueError):
                    EgressPolicy(allowed_content_types=bad_types)  # type: ignore[arg-type]

        # Reject bool, float, and non-finite numeric values on int fields
        for kwargs in [
            {"max_redirects": 2.9},
            {"max_redirects": True},
            {"max_redirects": False},
            {"max_redirects": float("nan")},
            {"max_redirects": float("inf")},
            {"request_timeout_seconds": 15.0},
            {"request_timeout_seconds": True},
            {"request_timeout_seconds": float("nan")},
            {"max_response_bytes": 65536.0},
            {"max_response_bytes": True},
            {"max_decompression_ratio": 5.5},
            {"max_decompression_ratio": True},
            {"max_decompression_ratio": float("inf")},
            {"allowed_ports": frozenset({80.0})},
            {"allow_idn": 1},
        ]:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    EgressPolicy(**kwargs)  # type: ignore[arg-type]

        # load_egress_policy rejects float/bool in JSON rather than truncating with int()
        for bad_val in (2.9, True):
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp_path = Path(tmpdir) / "timings.json"
                tmp_path.write_text(
                    '{"egress_proxy": {'
                    '"request_timeout_seconds": 15, '
                    f'"max_redirects": {"true" if bad_val is True else bad_val}, '
                    '"max_response_bytes": 2097152, '
                    '"max_decompression_ratio": 10, '
                    '"allowed_ports": [80, 443]}}',
                    encoding="utf-8",
                )
                with self.assertRaises(ValueError):
                    load_egress_policy(tmp_path)


class TestURLValidation(unittest.TestCase):
    def test_valid_public_http_and_https_urls(self) -> None:
        for url, expected_scheme, expected_host, expected_port in [
            ("http://example.com/path?a=1#frag", "http", "example.com", 80),
            ("HTTPS://Example.ORG:443/docs", "https", "example.org", 443),
            ("http://example.com:80", "http", "example.com", 80),
            ("https://93.184.216.34/index.html", "https", "93.184.216.34", 443),
            ("https://[2606:4700:4700::1111]/dns", "https", "2606:4700:4700::1111", 443),
        ]:
            with self.subTest(url=url):
                res = validate_url(url)
                self.assertEqual(res.scheme, expected_scheme)
                self.assertEqual(res.host, expected_host)
                self.assertEqual(res.port, expected_port)
                self.assertNotIn("#frag", res.normalized_url)

    def test_rejects_disallowed_schemes(self) -> None:
        for url in [
            "file:///etc/passwd",
            "gopher://127.0.0.1:6379/_INFO",
            "ftp://example.com/file",
            "javascript:alert(1)",
            "data:text/html,<h1>hi</h1>",
            "ws://example.com/socket",
            "//example.com/protocol-relative",
            "http:///etc/passwd",
        ]:
            with self.subTest(url=url):
                with self.assertRaises(URLValidationError):
                    validate_url(url)

    def test_rejects_credentials_in_url(self) -> None:
        for url in [
            "https://user:pass@example.com/",
            "https://user@example.com/",
            "https://@example.com/",
            "https://example.com@127.0.0.1/",
        ]:
            with self.subTest(url=url):
                with self.assertRaises(URLValidationError) as ctx:
                    validate_url(url)
                self.assertEqual(ctx.exception.code, "SSRF_CREDENTIALS_REJECTED")

    def test_rejects_non_standard_and_malformed_ports(self) -> None:
        for url in [
            "http://example.com:8080/",
            "https://example.com:8443/",
            "http://example.com:8000/healthz",
            "http://example.com:22/",
            "http://example.com:0/",
            "https://example.com:65536/",
            "https://example.com:0443/",
            "http://example.com:/",
            "https://[2606:4700:4700::1111]:8443/",
        ]:
            with self.subTest(url=url):
                with self.assertRaises(URLValidationError):
                    validate_url(url)

    def test_rejects_whitespace_control_chars_and_parser_differentials(self) -> None:
        for url in [
            "",
            " https://example.com/",
            "https://example.com/\r\nX-Injected: 1",
            "https://example.com/\x00",
            "http://evil.com\\@127.0.0.1/",
            "http://127.0.0.%31/",
            "http://[2606:4700:4700::1111%25eth0]/",
        ]:
            with self.subTest(url=url):
                with self.assertRaises((URLValidationError, BlockedAddressError)):
                    validate_url(url)

    def test_rejects_localhost_and_internal_names(self) -> None:
        for url in [
            "http://localhost/",
            "http://LOCALHOST./",
            "https://api.localhost/status",
            "http://localhost.localdomain/",
            "http://ip6-localhost/",
            "http://ip6-loopback/",
            "http://redis.internal/",
            "http://printer.local/",
            "http://1.0.0.127.in-addr.arpa/",
            "http://redis/",
            "http://intranet/",
        ]:
            with self.subTest(url=url):
                with self.assertRaises(BlockedHostError):
                    validate_url(url)

    def test_rejects_cloud_metadata_endpoints(self) -> None:
        for url in [
            "http://169.254.169.254/latest/meta-data/",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://v1.metadata.google.internal/",
            "http://metadata.goog/computeMetadata/v1/",
            "http://169.254.170.2/v2/credentials",
            "http://100.100.100.200/latest/meta-data/",
        ]:
            with self.subTest(url=url):
                with self.assertRaises((BlockedHostError, BlockedAddressError)) as ctx:
                    validate_url(url)
                self.assertEqual(ctx.exception.code, "SSRF_METADATA_BLOCKED")


class TestIPLiteralsAndRepresentations(unittest.TestCase):
    def test_rejects_non_public_ipv4_literals(self) -> None:
        for ip in [
            "127.0.0.1",
            "127.12.34.56",
            "0.0.0.0",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.1.1",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ]:
            with self.subTest(ip=ip):
                with self.assertRaises(BlockedAddressError):
                    validate_url(f"http://{ip}/")

    def test_rejects_non_public_ipv6_literals(self) -> None:
        for ip in [
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "ff02::1",
            "2001:db8::1",
            "2002:7f00:1::",
            "64:ff9b::127.0.0.1",
            "100::1",
        ]:
            with self.subTest(ip=ip):
                with self.assertRaises(BlockedAddressError):
                    validate_url(f"http://[{ip}]/")

    def test_rejects_ipv4_mapped_and_ipv4_compatible_ipv6(self) -> None:
        for ip, expected_code in [
            ("::ffff:127.0.0.1", "SSRF_IPV4_MAPPED_IPV6"),
            ("::ffff:7f00:1", "SSRF_IPV4_MAPPED_IPV6"),
            ("0:0:0:0:0:ffff:7f00:1", "SSRF_IPV4_MAPPED_IPV6"),
            ("::ffff:169.254.169.254", "SSRF_IPV4_MAPPED_IPV6"),
            ("::ffff:8.8.8.8", "SSRF_IPV4_MAPPED_IPV6"),
            ("::127.0.0.1", "SSRF_IPV4_COMPATIBLE_IPV6"),
            ("0:0:0:0:0:0:7f00:1", "SSRF_IPV4_COMPATIBLE_IPV6"),
            ("::10.0.0.1", "SSRF_IPV4_COMPATIBLE_IPV6"),
            ("::8.8.8.8", "SSRF_IPV4_COMPATIBLE_IPV6"),
        ]:
            with self.subTest(ip=ip):
                with self.assertRaises(BlockedAddressError) as ctx:
                    validate_url(f"http://[{ip}]/")
                self.assertEqual(ctx.exception.code, expected_code)

    def test_rejects_decimal_hex_octal_and_shorthand_ip_representations(self) -> None:
        for host in [
            "2130706433",           # decimal 127.0.0.1
            "2852039166",           # decimal 169.254.169.254
            "134744072",            # decimal 8.8.8.8 (still banned representation)
            "0",                    # decimal 0.0.0.0
            "0x7f000001",           # hex 127.0.0.1
            "0x7f.0x0.0x0.0x1",     # dotted hex
            "0x7f.0.0.1",           # mixed hex/decimal
            "0x08080808",           # hex 8.8.8.8
            "0177.0.0.1",           # octal 127.0.0.1
            "0177.0000.0000.0001",  # zero-padded octal
            "017700000001",         # single octal
            "010.010.010.010",      # octal 8.8.8.8
            "127.1",                # 2-part shorthand
            "127.0.1",              # 3-part shorthand
            "10.1",                 # 2-part shorthand
            "127.000.000.001",      # leading zero padded dotted quad
            "93.184.216.34.",       # trailing dot on IP literal
        ]:
            with self.subTest(host=host):
                with self.assertRaises(URLValidationError) as ctx:
                    validate_url(f"http://{host}/")
                self.assertEqual(ctx.exception.code, "SSRF_ALTERNATIVE_IP_REPRESENTATION")

    def test_validate_ip_address_direct(self) -> None:
        self.assertEqual(validate_ip_address("93.184.216.34"), ipaddress.IPv4Address("93.184.216.34"))
        self.assertEqual(
            validate_ip_address("2606:4700:4700::1111"),
            ipaddress.IPv6Address("2606:4700:4700::1111"),
        )
        with self.assertRaises(BlockedAddressError):
            validate_ip_address("fe80::1%eth0")


class TestIDNPunycodeHandling(unittest.TestCase):
    def test_explicit_idn_normalization_and_punycode_roundtrip(self) -> None:
        res_uni = validate_url("https://münchen.de/info")
        self.assertTrue(res_uni.is_idn)
        self.assertEqual(res_uni.host, "xn--mnchen-3ya.de")
        self.assertEqual(res_uni.unicode_host, "münchen.de")
        self.assertEqual(res_uni.normalized_url, "https://xn--mnchen-3ya.de/info")

        res_puny = validate_url("https://xn--mnchen-3ya.de/info")
        self.assertTrue(res_puny.is_idn)
        self.assertEqual(res_puny.host, "xn--mnchen-3ya.de")
        self.assertEqual(res_puny.unicode_host, "münchen.de")

        res_ar = validate_url("https://مثال.مصر/")
        self.assertTrue(res_ar.is_idn)
        self.assertEqual(res_ar.host, "xn--mgbh0fb.xn--wgbh1c")
        self.assertEqual(res_ar.unicode_host, "مثال.مصر")

    def test_rejects_deceptive_mixed_script_and_confusable_idns(self) -> None:
        mixed_cyrillic = "https://\u0435xample.com/"  # Cyrillic 'е' + Latin 'xample'
        mixed_puny = "https://" + "\u0435xample".encode("idna").decode("ascii") + ".com/"
        whole_cyrillic_homoglyph = "https://\u0430\u0440\u0440\u04cf\u0435.com/"  # аррӏе.com
        mixed_greek = "https://g\u03bf\u03bfgle.com/"  # Greek omicron
        fullwidth_ip = "https://\uff11\uff12\uff17.\uff10.\uff10.\uff11/"
        ideographic_dot_ip = "https://127\u30020\u30020\u30021/"
        circled_localhost = "https://\u24db\u24de\u24d2\u24d0\u24db\u24d7\u24de\u24e2\u24e3/"
        zero_width = "https://exa\u200bmple.com/"
        bidi_override = "https://\u202eexample.com/"
        bad_puny = "https://xn--not_valid_punycode---.com/"

        for url in [
            mixed_cyrillic,
            mixed_puny,
            whole_cyrillic_homoglyph,
            mixed_greek,
            fullwidth_ip,
            ideographic_dot_ip,
            circled_localhost,
            zero_width,
            bidi_override,
            bad_puny,
        ]:
            with self.subTest(url=url):
                with self.assertRaises(URLValidationError):
                    validate_url(url)

    def test_policy_can_strictly_reject_all_idn_and_punycode(self) -> None:
        strict_no_idn = EgressPolicy(allow_idn=False)
        for url in ["https://münchen.de/", "https://xn--mnchen-3ya.de/"]:
            with self.subTest(url=url):
                with self.assertRaises(URLValidationError) as ctx:
                    validate_url(url, policy=strict_no_idn)
                self.assertEqual(ctx.exception.code, "SSRF_IDN_REJECTED")


class TestDNSResolutionAndRebinding(unittest.TestCase):
    def test_resolve_and_validate_requires_all_a_and_aaaa_public(self) -> None:
        res = resolve_and_validate(
            "example.com",
            443,
            resolver=lambda host, port: ["93.184.216.34", "2606:4700:4700::1111"],
        )
        self.assertEqual(res.host, "example.com")
        self.assertEqual(res.sni_host, "example.com")
        self.assertEqual(
            res.pinned_ips,
            (
                ipaddress.IPv4Address("93.184.216.34"),
                ipaddress.IPv6Address("2606:4700:4700::1111"),
            ),
        )
        self.assertIn("pin the outbound socket", res.rebinding_mitigation)
        self.assertEqual(res.rebinding_mitigation, DNS_REBINDING_NOTE)

    def test_supports_single_arg_and_getaddrinfo_style_resolvers(self) -> None:
        res1 = resolve_and_validate("example.com", resolver=lambda h: ["93.184.216.34"])
        self.assertEqual(res1.pinned_ips, (ipaddress.IPv4Address("93.184.216.34"),))

        res2 = resolve_and_validate(
            "example.com",
            80,
            resolver=lambda h, p: [(2, 1, 6, "", ("93.184.216.34", p))],
        )
        self.assertEqual(res2.pinned_ips, (ipaddress.IPv4Address("93.184.216.34"),))

    def test_rejects_mixed_public_and_private_dns_answers(self) -> None:
        for answers in [
            ["93.184.216.34", "127.0.0.1"],
            ["93.184.216.34", "10.0.0.5"],
            ["93.184.216.34", "169.254.169.254"],
            ["2606:4700:4700::1111", "fd00:ec2::254"],
            ["93.184.216.34", "::ffff:127.0.0.1"],
            ["93.184.216.34", "::127.0.0.1"],
        ]:
            with self.subTest(answers=answers):
                with self.assertRaises(BlockedAddressError):
                    resolve_and_validate("evil.example.com", resolver=lambda h: answers)

    def test_rejects_empty_and_failed_dns_and_rebinding_second_lookup(self) -> None:
        with self.assertRaises(DNSValidationError) as ctx:
            resolve_and_validate("empty.example.com", resolver=lambda h: [])
        self.assertEqual(ctx.exception.code, "SSRF_DNS_EMPTY")

        def failing_resolver(_host: str) -> list[str]:
            raise OSError("NXDOMAIN")

        with self.assertRaises(DNSValidationError) as ctx2:
            resolve_and_validate("missing.example.com", resolver=failing_resolver)
        self.assertEqual(ctx2.exception.code, "SSRF_DNS_RESOLUTION_FAILED")

        # Simulated DNS rebinding: first answer is public, subsequent lookup flips to 127.0.0.1
        sequence = iter([["93.184.216.34"], ["127.0.0.1"]])
        first = resolve_and_validate("rebind.example.com", resolver=lambda h: next(sequence))
        self.assertEqual(first.pinned_ips, (ipaddress.IPv4Address("93.184.216.34"),))
        with self.assertRaises(BlockedAddressError):
            resolve_and_validate("rebind.example.com", resolver=lambda h: next(sequence))

    def test_resolve_and_validate_blocks_metadata_localhost_and_alt_ip_without_calling_resolver(self) -> None:
        def must_not_be_called(_host: str) -> list[str]:
            raise AssertionError("resolver must not be invoked for blocked host/IP")

        for host in [
            "metadata.google.internal",
            "localhost",
            "169.254.169.254",
            "[fd00:ec2::254]",
            "2130706433",
            "0x7f000001",
            "::ffff:127.0.0.1",
        ]:
            with self.subTest(host=host):
                with self.assertRaises((BlockedHostError, BlockedAddressError, URLValidationError)):
                    resolve_and_validate(host, resolver=must_not_be_called)


class TestRedirectChainValidation(unittest.TestCase):
    def test_allows_up_to_3_safe_redirects_and_relative_hops(self) -> None:
        hops = validate_redirect_chain(
            "https://example.com/start",
            [
                "/step1",
                "https://cdn.example.com/step2",
                "sub/step3",
            ],
            resolver=lambda h: ["93.184.216.34"],
        )
        self.assertEqual(len(hops), 4)
        self.assertEqual(hops[0].hop_number, 0)
        self.assertEqual(hops[3].hop_number, 3)
        self.assertEqual(hops[3].validated_url.normalized_url, "https://cdn.example.com/sub/step3")

    def test_rejects_fourth_redirect_exceeding_max_3(self) -> None:
        with self.assertRaises(RedirectValidationError) as ctx:
            validate_redirect_chain(
                "https://example.com/0",
                ["/1", "/2", "/3", "/4"],
                resolver=lambda h: ["93.184.216.34"],
            )
        self.assertEqual(ctx.exception.code, "SSRF_REDIRECT_LIMIT_EXCEEDED")

    def test_rejects_https_to_http_downgrade(self) -> None:
        with self.assertRaises(RedirectValidationError) as ctx:
            validate_redirect_chain(
                "https://example.com/start",
                ["http://example.com/downgraded"],
                resolver=lambda h: ["93.184.216.34"],
            )
        self.assertEqual(ctx.exception.code, "SSRF_HTTPS_DOWNGRADE")

        with self.assertRaises(RedirectValidationError) as ctx2:
            validate_redirect_hop(
                "https://example.com/a",
                "http://other.example.org/b",
                hop_number=1,
            )
        self.assertEqual(ctx2.exception.code, "SSRF_HTTPS_DOWNGRADE")

    def test_rejects_redirect_to_private_metadata_or_bad_dns(self) -> None:
        for location in [
            "http://169.254.169.254/latest/meta-data/",
            "//127.0.0.1/admin",
            "https://[::ffff:127.0.0.1]/",
            "https://[fd00:ec2::254]/",
            "https://metadata.google.internal/",
            "file:///etc/passwd",
            "https://example.com:8080/internal",
        ]:
            with self.subTest(location=location):
                with self.assertRaises((BlockedAddressError, BlockedHostError, URLValidationError)):
                    validate_redirect_chain(
                        "http://example.com/start",
                        [location],
                        resolver=lambda h: ["93.184.216.34"],
                    )

        # Redirect to an external-looking domain whose DNS resolves to private 10.0.0.1
        dns_map = {
            "example.com": ["93.184.216.34"],
            "evil-target.example.org": ["10.0.0.1"],
        }
        with self.assertRaises(BlockedAddressError):
            validate_redirect_chain(
                "https://example.com/start",
                ["https://evil-target.example.org/secret"],
                resolver=lambda h: dns_map[h],
            )

    def test_redirect_fail_closed_dns_without_explicit_resolver(self) -> None:
        dns_map = {
            "example.com": ["93.184.216.34"],
            "private-hop.example.org": ["10.0.0.1"],
            "safe-hop.example.org": ["93.184.216.35"],
        }

        # Redirect to hostname resolving private is rejected WITHOUT explicit resolver
        with mock.patch(
            "app.egress.policy._default_getaddrinfo_resolver",
            side_effect=lambda host, port: dns_map[host],
        ):
            with self.assertRaises(BlockedAddressError):
                validate_redirect_chain(
                    "https://example.com/start",
                    ["https://private-hop.example.org/secret"],
                )
            with self.assertRaises(BlockedAddressError):
                validate_redirect_hop(
                    "https://example.com/start",
                    "https://private-hop.example.org/secret",
                    hop_number=1,
                )

            # Public resolution via default resolver populates dns_result on every hop
            hops = validate_redirect_chain(
                "https://example.com/start",
                ["https://safe-hop.example.org/next"],
            )
            self.assertIsNotNone(hops[0].dns_result)
            self.assertIsNotNone(hops[1].dns_result)
            self.assertEqual(
                hops[1].dns_result.pinned_ips,  # type: ignore[union-attr]
                (ipaddress.IPv4Address("93.184.216.35"),),
            )

        # Also verify via socket.getaddrinfo seam without explicit resolver
        with mock.patch(
            "socket.getaddrinfo",
            side_effect=lambda host, port, type=None: [
                (2, 1, 6, "", ("93.184.216.34" if host == "example.com" else "127.0.0.1", port))
            ],
        ):
            with self.assertRaises(BlockedAddressError):
                validate_redirect_chain(
                    "https://example.com/start",
                    ["https://rebind-target.example.org/"],
                )

        # Default resolver failure fails closed (DNSValidationError)
        with mock.patch(
            "app.egress.policy._default_getaddrinfo_resolver",
            side_effect=OSError("NXDOMAIN"),
        ):
            with self.assertRaises(DNSValidationError):
                validate_redirect_chain("https://example.com/start", ["/next"])

        # Reject bool/float/NaN hop_number and port
        for bad_hop in (True, 1.5, float("nan")):
            with self.subTest(bad_hop=bad_hop):
                with self.assertRaises(RedirectValidationError):
                    validate_redirect_hop(
                        "https://example.com/start",
                        "/next",
                        hop_number=bad_hop,  # type: ignore[arg-type]
                        resolver=lambda h: ["93.184.216.34"],
                    )
        for bad_port in (True, 443.0):
            with self.subTest(bad_port=bad_port):
                with self.assertRaises(URLValidationError):
                    resolve_and_validate(
                        "example.com",
                        port=bad_port,  # type: ignore[arg-type]
                        resolver=lambda h: ["93.184.216.34"],
                    )


class TestResponseLimitsAndMime(unittest.TestCase):
    def test_allows_permitted_mime_types_and_valid_limits(self) -> None:
        for mime in [
            "text/html",
            "Text/HTML; charset=utf-8",
            "text/plain; charset=us-ascii",
            "application/json",
            "application/xhtml+xml; charset=utf-8",
        ]:
            with self.subTest(mime=mime):
                res = validate_response_limits(
                    content_type=mime,
                    content_length=2097152,
                    compressed_size=500_000,
                    decompressed_size=2_097_152,
                    elapsed_seconds=14.9,
                )
                self.assertIn(res.content_type, ALLOWED_CONTENT_TYPES)

    def test_rejects_disallowed_missing_and_ambiguous_mime_types(self) -> None:
        for mime in [
            None,
            "",
            "application/octet-stream",
            "text/javascript",
            "application/javascript",
            "image/svg+xml",
            "application/xml",
            "text/xml",
            "application/pdf",
            "text/html\r\nX-Evil: 1",
        ]:
            with self.subTest(mime=mime):
                with self.assertRaises(ResponseValidationError):
                    validate_response_limits(content_type=mime)

        with self.assertRaises(ResponseValidationError) as ctx:
            validate_response_headers(
                [("Content-Type", "text/html"), ("Content-Type", "application/octet-stream")]
            )
        self.assertEqual(ctx.exception.code, "EGRESS_AMBIGUOUS_MIME")

    def test_rejects_oversize_content_length_body_and_timeout(self) -> None:
        with self.assertRaises(ResponseValidationError) as ctx_cl:
            validate_response_headers(
                {"Content-Type": "text/html", "Content-Length": str(2 * 1024 * 1024 + 1)}
            )
        self.assertEqual(ctx_cl.exception.code, "EGRESS_CONTENT_LENGTH_EXCEEDED")

        with self.assertRaises(ResponseValidationError) as ctx_dec:
            validate_response_limits(
                content_type="text/html",
                compressed_size=500_000,
                decompressed_size=2_500_000,
            )
        self.assertEqual(ctx_dec.exception.code, "EGRESS_DECOMPRESSED_TOO_LARGE")

        with self.assertRaises(ResponseValidationError) as ctx_time:
            validate_response_limits(
                content_type="text/html",
                elapsed_seconds=15.1,
            )
        self.assertEqual(ctx_time.exception.code, "EGRESS_TIMEOUT_EXCEEDED")

    def test_decompress_with_limit_enforces_2mb_and_10x_ratio(self) -> None:
        # Valid gzip payload within 2MB and <= 10:1 ratio
        raw_mixed = b"".join(
            hashlib.sha256(f"chunk-{i}".encode("ascii")).digest() for i in range(128)
        )
        gz_ok = gzip.compress(raw_mixed)
        self.assertLessEqual(len(raw_mixed), len(gz_ok) * 10)
        out = decompress_with_limit(
            [gz_ok[:500], gz_ok[500:]],
            content_type="application/json",
            content_encoding="gzip",
            content_length=len(gz_ok),
        )
        self.assertEqual(out, raw_mixed)

        # Decompression bomb exceeding 2MB cap (e.g. 5MB zeros compressed to < 10KB, TC-SEC-38)
        bomb_5mb = gzip.compress(b"A" * (5 * 1024 * 1024))
        self.assertLess(len(bomb_5mb), 100 * 1024)
        with self.assertRaises(ResponseValidationError) as ctx_bomb:
            decompress_with_limit(
                bomb_5mb,
                content_type="text/html",
                content_encoding="gzip",
            )
        self.assertEqual(ctx_bomb.exception.code, "EGRESS_DECOMPRESSED_TOO_LARGE")

        # Decompression ratio bomb under 2MB (> 10:1 ratio)
        ratio_bomb = zlib.compress(b"B" * 50_000)
        with self.assertRaises(ResponseValidationError) as ctx_ratio:
            decompress_with_limit(
                ratio_bomb,
                content_type="text/plain",
                content_encoding="deflate",
            )
        self.assertEqual(ctx_ratio.exception.code, "EGRESS_DECOMPRESSION_BOMB")

        # Exact 2 MiB identity boundary passes; 2 MiB + 1 byte fails
        exact_2mb = b"x" * (2 * 1024 * 1024)
        self.assertEqual(
            len(
                decompress_with_limit(
                    [exact_2mb[: 1024 * 1024], exact_2mb[1024 * 1024 :]],
                    content_type="text/plain",
                    content_encoding="identity",
                    content_length=len(exact_2mb),
                )
            ),
            2 * 1024 * 1024,
        )
        with self.assertRaises(ResponseValidationError) as ctx_over:
            decompress_with_limit(
                [exact_2mb, b"!"],
                content_type="text/plain",
                content_encoding="identity",
            )
        self.assertEqual(ctx_over.exception.code, "EGRESS_RESPONSE_TOO_LARGE")

        # Raw deflate (without zlib header) within limits succeeds
        raw_compressor = zlib.compressobj(wbits=-zlib.MAX_WBITS)
        raw_deflated = raw_compressor.compress(raw_mixed) + raw_compressor.flush()
        self.assertEqual(
            decompress_with_limit(
                raw_deflated,
                content_type="text/html",
                content_encoding="deflate",
            ),
            raw_mixed,
        )

        # Stacked encoding rejected
        with self.assertRaises(ResponseValidationError) as ctx_enc:
            decompress_with_limit(
                b"abc",
                content_type="text/plain",
                content_encoding="gzip, gzip",
            )
        self.assertEqual(ctx_enc.exception.code, "EGRESS_DISALLOWED_ENCODING")

    def test_decompress_with_limit_rejects_truncated_trailing_multimember_and_empty(self) -> None:
        sample = b"hello world! " * 8
        gz_valid = gzip.compress(sample)
        zlib_valid = zlib.compress(sample)
        raw_comp = zlib.compressobj(wbits=-zlib.MAX_WBITS)
        raw_valid = raw_comp.compress(sample) + raw_comp.flush()

        # Truncated streams (missing trailer / EOF) must be rejected
        for encoding, truncated in [
            ("gzip", gz_valid[:-4]),
            ("gzip", gz_valid[: len(gz_valid) // 2]),
            ("x-gzip", gz_valid[:-2]),
            ("deflate", zlib_valid[:-2]),
            ("deflate", zlib_valid[:-4]),
            ("deflate", raw_valid[:-2]),
        ]:
            with self.subTest(case="truncated", encoding=encoding, length=len(truncated)):
                with self.assertRaises(ResponseValidationError) as ctx:
                    decompress_with_limit(
                        truncated,
                        content_type="text/plain",
                        content_encoding=encoding,
                    )
                self.assertEqual(ctx.exception.code, "EGRESS_DECOMPRESSION_ERROR")

        # Trailing garbage / unused_data rejected (both single-chunk and multi-chunk)
        for encoding, payload in [
            ("gzip", gz_valid + b"TRAILING_GARBAGE"),
            ("gzip", [gz_valid, b"TRAILING_GARBAGE"]),
            ("x-gzip", gz_valid + b"\x00"),
            ("deflate", zlib_valid + b"TRAILING_GARBAGE"),
            ("deflate", [zlib_valid, b"EXTRA"]),
            ("deflate", raw_valid + b"TRAILING_GARBAGE"),
        ]:
            with self.subTest(case="trailing", encoding=encoding):
                with self.assertRaises(ResponseValidationError) as ctx:
                    decompress_with_limit(
                        payload,
                        content_type="text/plain",
                        content_encoding=encoding,
                    )
                self.assertEqual(ctx.exception.code, "EGRESS_DECOMPRESSION_ERROR")

        # Multi-member gzip explicitly rejected (single chunk and chunked)
        gz_member2 = gzip.compress(b"second member")
        for payload in (gz_valid + gz_member2, [gz_valid, gz_member2]):
            with self.subTest(case="multi-member-gzip"):
                with self.assertRaises(ResponseValidationError) as ctx:
                    decompress_with_limit(
                        payload,
                        content_type="text/plain",
                        content_encoding="gzip",
                    )
                self.assertEqual(ctx.exception.code, "EGRESS_DECOMPRESSION_ERROR")

        # Empty payload rejected for non-identity encoding
        for encoding in ("gzip", "x-gzip", "deflate"):
            for empty_payload in (b"", [b"", b""]):
                with self.subTest(case="empty", encoding=encoding, payload=empty_payload):
                    with self.assertRaises(ResponseValidationError) as ctx:
                        decompress_with_limit(
                            empty_payload,
                            content_type="text/plain",
                            content_encoding=encoding,
                        )
                    self.assertEqual(ctx.exception.code, "EGRESS_DECOMPRESSION_ERROR")

        # Valid empty-content gzip stream (has gzip header+trailer) and empty identity still work
        self.assertEqual(
            decompress_with_limit(
                gzip.compress(b""),
                content_type="text/plain",
                content_encoding="gzip",
            ),
            b"",
        )
        self.assertEqual(
            decompress_with_limit(
                b"",
                content_type="text/plain",
                content_encoding="identity",
                content_length=0,
            ),
            b"",
        )

    def test_decompress_with_limit_enforces_exact_content_length_match(self) -> None:
        raw_mixed = b"".join(
            hashlib.sha256(f"cl-{i}".encode("ascii")).digest() for i in range(64)
        )
        gz_ok = gzip.compress(raw_mixed)
        zlib_ok = zlib.compress(raw_mixed)

        # Exact match as int and str succeeds
        self.assertEqual(
            decompress_with_limit(
                gz_ok,
                content_type="application/json",
                content_encoding="gzip",
                content_length=str(len(gz_ok)),
            ),
            raw_mixed,
        )

        # Mismatched Content-Length rejected for gzip, deflate, and identity
        for encoding, payload, actual_len in [
            ("gzip", gz_ok, len(gz_ok)),
            ("deflate", zlib_ok, len(zlib_ok)),
            ("identity", raw_mixed, len(raw_mixed)),
        ]:
            for bad_cl in (actual_len - 1, actual_len + 1, 0):
                with self.subTest(encoding=encoding, bad_cl=bad_cl, actual_len=actual_len):
                    with self.assertRaises(ResponseValidationError) as ctx:
                        decompress_with_limit(
                            payload,
                            content_type="application/json",
                            content_encoding=encoding,
                            content_length=bad_cl,
                        )
                    self.assertEqual(ctx.exception.code, "EGRESS_CONTENT_LENGTH_MISMATCH")

    def test_response_limits_rejects_non_finite_and_invalid_numeric_types(self) -> None:
        for bad_elapsed in (float("nan"), float("inf"), float("-inf"), True, False):
            with self.subTest(bad_elapsed=bad_elapsed):
                with self.assertRaises(ResponseValidationError) as ctx:
                    validate_response_limits(
                        content_type="text/html",
                        elapsed_seconds=bad_elapsed,  # type: ignore[arg-type]
                    )
                self.assertEqual(ctx.exception.code, "EGRESS_INVALID_ELAPSED")

        for bad_size in (float("nan"), float("inf"), 10.5, True, False):
            with self.subTest(field="compressed_size", bad_size=bad_size):
                with self.assertRaises(ResponseValidationError) as ctx:
                    validate_response_limits(
                        content_type="text/html",
                        compressed_size=bad_size,  # type: ignore[arg-type]
                    )
                self.assertEqual(ctx.exception.code, "EGRESS_INVALID_SIZE")

            with self.subTest(field="decompressed_size", bad_size=bad_size):
                with self.assertRaises(ResponseValidationError) as ctx:
                    validate_response_limits(
                        content_type="text/html",
                        decompressed_size=bad_size,  # type: ignore[arg-type]
                    )
                self.assertEqual(ctx.exception.code, "EGRESS_INVALID_SIZE")


if __name__ == "__main__":
    unittest.main()
