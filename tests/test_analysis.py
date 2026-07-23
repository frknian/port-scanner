"""Unit tests for SSL certificate helpers and HTTP header evaluation.

All tests are offline: the network code is separated from the parsing
and evaluation logic, which is exercised directly.
"""

import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from portscanner.core import ssl_analysis
from portscanner.core.http_headers import (
    SECURITY_HEADERS,
    _make_connection,
    _request,
    evaluate_headers,
    is_http_service,
    is_tls_service,
)
from portscanner.core.ssl_analysis import (
    build_certificate_info,
    decode_certificate_details,
    decode_oid,
    extract_signature_algorithm,
    format_name,
)

# DER building blocks for synthetic certificates.
SHA256_WITH_RSA = bytes(
    [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]
)  # OID 1.2.840.113549.1.1.11


def _tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag, len(value)]) + value


def _seq(*values: bytes) -> bytes:
    return _tlv(0x30, b"".join(values))


def _certificate_der(oid_value: bytes) -> bytes:
    """Minimal Certificate ::= SEQUENCE { tbs, signatureAlgorithm, sig }."""
    tbs = _seq(_tlv(0x02, b"\x01"))  # dummy tbsCertificate
    algorithm = _seq(_tlv(0x06, oid_value), _tlv(0x05, b""))
    signature = _tlv(0x03, b"\x00\xff")
    return _seq(tbs, algorithm, signature)


def _name(common_name: str) -> bytes:
    attribute = _seq(
        _tlv(0x06, bytes([0x55, 0x04, 0x03])),
        _tlv(0x0C, common_name.encode()),
    )
    return _seq(_tlv(0x31, attribute))


def _full_certificate_der() -> bytes:
    algorithm = _seq(_tlv(0x06, SHA256_WITH_RSA), _tlv(0x05, b""))
    validity = _seq(
        _tlv(0x17, b"250101000000Z"),
        _tlv(0x17, b"270101000000Z"),
    )
    tbs = _seq(
        _tlv(0xA0, _tlv(0x02, b"\x02")),
        _tlv(0x02, b"\x01"),
        algorithm,
        _name("Test CA"),
        validity,
        _name("example.com"),
        _seq(),  # subjectPublicKeyInfo is not needed by the decoder
    )
    return _seq(tbs, algorithm, _tlv(0x03, b"\x00\xff"))


class TestExtractSignatureAlgorithm(unittest.TestCase):
    def test_known_oid_maps_to_name(self):
        der = _certificate_der(SHA256_WITH_RSA)
        self.assertEqual(extract_signature_algorithm(der),
                         "sha256WithRSAEncryption")

    def test_unknown_oid_returned_dotted(self):
        der = _certificate_der(bytes([0x2B, 0x06, 0x01, 0x02]))
        self.assertEqual(extract_signature_algorithm(der), "1.3.6.1.2")

    def test_garbage_returns_unknown(self):
        self.assertEqual(extract_signature_algorithm(b"not der"), "unknown")
        self.assertEqual(extract_signature_algorithm(b""), "unknown")


class TestDecodeOid(unittest.TestCase):
    def test_decodes_dotted_form(self):
        self.assertEqual(decode_oid(SHA256_WITH_RSA),
                         "1.2.840.113549.1.1.11")

    def test_empty_raises(self):
        with self.assertRaises(ValueError):
            decode_oid(b"")


class TestDecodeCertificateDetails(unittest.TestCase):
    def test_decodes_unverified_certificate_fields(self):
        details = decode_certificate_details(_full_certificate_der())
        self.assertEqual(details["subject"], ((("commonName", "example.com"),),))
        self.assertEqual(details["issuer"], ((("commonName", "Test CA"),),))
        self.assertEqual(details["notBefore"], "Jan 01 00:00:00 2025 GMT")
        self.assertEqual(details["notAfter"], "Jan 01 00:00:00 2027 GMT")

    def test_ip_scan_retries_value_error_unverified(self):
        sentinel = object()
        with patch.object(
            ssl_analysis,
            "_fetch",
            side_effect=[ValueError("check_hostname"), sentinel],
        ) as fetch:
            result = ssl_analysis.analyze_certificate("192.0.2.10")
        self.assertIs(result, sentinel)
        self.assertFalse(fetch.call_args_list[1].kwargs["verify"])


class TestFormatName(unittest.TestCase):
    def test_renders_common_attributes(self):
        name = (
            (("countryName", "US"),),
            (("organizationName", "Example Inc"),),
            (("commonName", "example.com"),),
        )
        self.assertEqual(format_name(name), "C=US, O=Example Inc, CN=example.com")

    def test_empty_name_is_unknown(self):
        self.assertEqual(format_name(()), "unknown")


class TestBuildCertificateInfo(unittest.TestCase):
    @staticmethod
    def _cert_dict() -> dict:
        return {
            "subject": ((("commonName", "example.com"),),),
            "issuer": ((("commonName", "Test CA"),),),
            "notBefore": "Jan  1 00:00:00 2025 GMT",
            "notAfter": "Jan  1 00:00:00 2027 GMT",
        }

    def test_valid_certificate(self):
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        info = build_certificate_info(
            self._cert_dict(), b"", "TLSv1.3", "example.com", 443, now
        )
        self.assertEqual(info.subject, "CN=example.com")
        self.assertEqual(info.issuer, "CN=Test CA")
        self.assertEqual(info.tls_version, "TLSv1.3")
        self.assertEqual(info.days_remaining, 365)
        self.assertFalse(info.expired)
        self.assertEqual(info.signature_algorithm, "unknown")

    def test_expired_certificate(self):
        now = datetime(2028, 1, 1, tzinfo=timezone.utc)
        info = build_certificate_info(self._cert_dict(), b"", "TLSv1.2",
                                      now=now)
        self.assertTrue(info.expired)
        self.assertLess(info.days_remaining, 0)

    def test_missing_dates_are_tolerated(self):
        info = build_certificate_info({}, b"", "TLSv1.3")
        self.assertEqual(info.subject, "unknown")


class TestEvaluateHeaders(unittest.TestCase):
    def test_all_present(self):
        headers = {
            "Strict-Transport-Security": "max-age=63072000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=()",
        }
        findings = evaluate_headers(headers)
        self.assertEqual(len(findings), len(SECURITY_HEADERS))
        self.assertTrue(all(f.present for f in findings))

    def test_case_insensitive_lookup(self):
        findings = evaluate_headers({"x-frame-options": "SAMEORIGIN"})
        by_name = {f.name: f for f in findings}
        self.assertTrue(by_name["X-Frame-Options"].present)
        self.assertEqual(by_name["X-Frame-Options"].value, "SAMEORIGIN")

    def test_missing_header_has_recommendation(self):
        findings = evaluate_headers({})
        self.assertTrue(all(not f.present for f in findings))
        self.assertTrue(all(f.recommendation for f in findings))


class TestHeaderNetworking(unittest.TestCase):
    def test_https_connection_keeps_address_and_sni_separate(self):
        connection = _make_connection(
            "192.0.2.10",
            443,
            True,
            1.0,
            server_hostname="example.com",
        )
        self.assertEqual(connection._connect_host, "192.0.2.10")
        self.assertEqual(connection._tls_server_hostname, "example.com")

    def test_request_does_not_read_response_body(self):
        class Response:
            status = 200

            @staticmethod
            def getheaders():
                return [("Server", "test")]

            @staticmethod
            def read():
                raise AssertionError("response body should not be read")

        class Connection:
            def request(self, method, path, headers):
                self.request_args = (method, path, headers)

            @staticmethod
            def getresponse():
                return Response()

        status, headers = _request(Connection(), "GET", {})
        self.assertEqual(status, 200)
        self.assertEqual(headers["Server"], "test")


class TestServiceDetection(unittest.TestCase):
    def test_http_services(self):
        self.assertTrue(is_http_service("http", 80))
        self.assertTrue(is_http_service("https", 443))
        self.assertFalse(is_http_service("ssh", 22))

    def test_tls_services(self):
        self.assertTrue(is_tls_service("https", 443))
        self.assertTrue(is_tls_service("unknown", 8443))
        self.assertFalse(is_tls_service("http", 80))


if __name__ == "__main__":
    unittest.main()
