"""SSL/TLS certificate analysis for HTTPS and other TLS services.

Uses only the standard library (``ssl`` + ``socket``). The signature
algorithm is not exposed by ``ssl.getpeercert()``, so a minimal DER
parser extracts it from the certificate's outer ``signatureAlgorithm``
field — just enough ASN.1 for this one purpose, no external dependency.
"""

from __future__ import annotations

import logging
import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

# X.509 attribute short names for readable subject/issuer rendering.
_NAME_OIDS = {
    "commonName": "CN",
    "organizationName": "O",
    "organizationalUnitName": "OU",
    "countryName": "C",
    "stateOrProvinceName": "ST",
    "localityName": "L",
    "emailAddress": "email",
}

_DER_NAME_OIDS = {
    "2.5.4.3": "commonName",
    "2.5.4.6": "countryName",
    "2.5.4.7": "localityName",
    "2.5.4.8": "stateOrProvinceName",
    "2.5.4.10": "organizationName",
    "2.5.4.11": "organizationalUnitName",
    "1.2.840.113549.1.9.1": "emailAddress",
}

# Signature algorithm OIDs seen in the wild.
_SIGNATURE_OIDS = {
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}


class CertificateError(Exception):
    """Raised when certificate retrieval or parsing fails."""


@dataclass
class CertificateInfo:
    """Parsed details of a TLS server certificate."""

    host: str
    port: int
    subject: str
    issuer: str
    tls_version: str
    signature_algorithm: str
    valid_from: datetime
    valid_until: datetime
    days_remaining: int
    expired: bool


def analyze_certificate(
    host: str,
    port: int = 443,
    timeout: float = 5.0,
    server_hostname: str | None = None,
) -> CertificateInfo:
    """Retrieve and parse the TLS certificate of ``host:port``.

    A verified handshake is attempted first; if verification fails (e.g.
    self-signed certificates, IP literals without SANs) the handshake is
    retried without verification so the certificate can still be
    inspected. Raises :class:`CertificateError` when no certificate can
    be obtained at all.
    """
    try:
        return _fetch(host, port, timeout, server_hostname, verify=True)
    except (ssl.SSLError, ValueError) as exc:
        logger.debug("Verified TLS handshake failed for %s:%s (%s); "
                     "retrying unverified", host, port, exc)
        try:
            return _fetch(host, port, timeout, server_hostname, verify=False)
        except (CertificateError, ssl.SSLError, OSError, ValueError) as exc2:
            raise CertificateError(
                f"Could not retrieve certificate from {host}:{port}: {exc2}"
            ) from exc2
    except OSError as exc:
        raise CertificateError(
            f"Could not connect to {host}:{port}: {exc}"
        ) from exc


def _fetch(
    host: str,
    port: int,
    timeout: float,
    server_hostname: str | None,
    verify: bool,
) -> CertificateInfo:
    if verify:
        context = ssl.create_default_context()
        # Hostname checking needs a server name. IP-only scans are still
        # verified against the trust store, then retried unverified if the
        # certificate does not contain a matching IP SAN.
        tls_server_name = server_hostname or host
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        tls_server_name = server_hostname

    with socket.create_connection((host, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=tls_server_name) as tls:
            cert = tls.getpeercert()
            der = tls.getpeercert(binary_form=True)
            tls_version = tls.version() or "unknown"

    if not cert and der:
        try:
            cert = decode_certificate_details(der)
        except ValueError as exc:
            raise CertificateError(
                f"Could not parse certificate from {host}:{port}: {exc}"
            ) from exc
    return build_certificate_info(cert, der or b"", tls_version, host, port)


def build_certificate_info(
    cert: dict,
    der: bytes,
    tls_version: str,
    host: str = "",
    port: int = 443,
    now: datetime | None = None,
) -> CertificateInfo:
    """Assemble :class:`CertificateInfo` from raw certificate data.

    Split from the network code so it can be unit-tested deterministically.
    """
    now = now or datetime.now(timezone.utc)
    valid_from = _parse_cert_time(cert.get("notBefore", "")) or now
    valid_until = _parse_cert_time(cert.get("notAfter", "")) or now
    days_remaining = (valid_until - now).days
    return CertificateInfo(
        host=host,
        port=port,
        subject=format_name(cert.get("subject", ())),
        issuer=format_name(cert.get("issuer", ())),
        tls_version=tls_version,
        signature_algorithm=extract_signature_algorithm(der),
        valid_from=valid_from,
        valid_until=valid_until,
        days_remaining=days_remaining,
        expired=days_remaining < 0,
    )


def _parse_cert_time(value: str) -> datetime | None:
    """Parse 'Jul 22 12:00:00 2026 GMT' into an aware datetime."""
    if not value:
        return None
    try:
        ts = ssl.cert_time_to_seconds(value)
    except (ValueError, TypeError):
        return None
    return datetime.fromtimestamp(ts, timezone.utc)


def format_name(name: tuple) -> str:
    """Render getpeercert() subject/issuer tuples as 'CN=x, O=y'."""
    parts: list[str] = []
    for rdn in name or ():
        for key, value in rdn:
            parts.append(f"{_NAME_OIDS.get(key, key)}={value}")
    return ", ".join(parts) or "unknown"


# ----------------------------------------------------------------------
# Minimal DER/ASN.1 parsing (only what the signatureAlgorithm needs)
# ----------------------------------------------------------------------

def _read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """Read one TLV record. Returns (tag, value, next_offset)."""
    if offset + 2 > len(data):
        raise ValueError("truncated DER record")
    tag = data[offset]
    length = data[offset + 1]
    pos = offset + 2
    if length & 0x80:  # long form
        num_octets = length & 0x7F
        if num_octets == 0 or num_octets > 4 or pos + num_octets > len(data):
            raise ValueError("invalid DER length")
        length = int.from_bytes(data[pos:pos + num_octets], "big")
        pos += num_octets
    if pos + length > len(data):
        raise ValueError("DER length exceeds buffer")
    return tag, data[pos:pos + length], pos + length


def decode_oid(value: bytes) -> str:
    """Decode a DER OBJECT IDENTIFIER value into dotted form."""
    if not value:
        raise ValueError("empty OID")
    first_arc = min(value[0] // 40, 2)
    numbers = [first_arc, value[0] - first_arc * 40]
    current = 0
    for byte in value[1:]:
        current = (current << 7) | (byte & 0x7F)
        if not byte & 0x80:
            numbers.append(current)
            current = 0
    if current:
        raise ValueError("truncated OID arc")
    return ".".join(str(n) for n in numbers)


def decode_certificate_details(der: bytes) -> dict:
    """Decode the issuer, subject and validity from an X.509 certificate.

    ``SSLSocket.getpeercert()`` returns an empty mapping when verification
    is disabled. This small DER decoder recovers the fields needed by the
    report so self-signed and otherwise untrusted certificates are not
    presented with fabricated dates.
    """
    outer_tag, certificate, _ = _read_tlv(der, 0)
    if outer_tag != 0x30:
        raise ValueError("certificate is not a DER SEQUENCE")
    tbs_tag, tbs, _ = _read_tlv(certificate, 0)
    if tbs_tag != 0x30:
        raise ValueError("missing TBSCertificate")

    offset = 0
    tag, _value, next_offset = _read_tlv(tbs, offset)
    if tag == 0xA0:  # optional explicit version
        offset = next_offset

    _tag, _serial, offset = _read_tlv(tbs, offset)
    _tag, _signature, offset = _read_tlv(tbs, offset)
    issuer_tag, issuer, offset = _read_tlv(tbs, offset)
    validity_tag, validity, offset = _read_tlv(tbs, offset)
    subject_tag, subject, _ = _read_tlv(tbs, offset)
    if issuer_tag != 0x30 or validity_tag != 0x30 or subject_tag != 0x30:
        raise ValueError("invalid certificate name or validity field")

    _before_tag, before, validity_offset = _read_tlv(validity, 0)
    _after_tag, after, _ = _read_tlv(validity, validity_offset)
    valid_from = _decode_der_time(_before_tag, before)
    valid_until = _decode_der_time(_after_tag, after)
    return {
        "subject": _decode_der_name(subject),
        "issuer": _decode_der_name(issuer),
        "notBefore": valid_from.strftime("%b %d %H:%M:%S %Y GMT"),
        "notAfter": valid_until.strftime("%b %d %H:%M:%S %Y GMT"),
    }


def _decode_der_name(value: bytes) -> tuple:
    rdns: list[tuple[tuple[str, str], ...]] = []
    offset = 0
    while offset < len(value):
        set_tag, rdn_set, offset = _read_tlv(value, offset)
        if set_tag != 0x31:
            raise ValueError("invalid relative distinguished name")
        attributes: list[tuple[str, str]] = []
        set_offset = 0
        while set_offset < len(rdn_set):
            sequence_tag, attribute, set_offset = _read_tlv(rdn_set, set_offset)
            if sequence_tag != 0x30:
                raise ValueError("invalid name attribute")
            oid_tag, oid_value, attribute_offset = _read_tlv(attribute, 0)
            if oid_tag != 0x06:
                raise ValueError("name attribute is missing an OID")
            string_tag, string_value, _ = _read_tlv(attribute, attribute_offset)
            oid = decode_oid(oid_value)
            attributes.append((
                _DER_NAME_OIDS.get(oid, oid),
                _decode_der_string(string_tag, string_value),
            ))
        rdns.append(tuple(attributes))
    return tuple(rdns)


def _decode_der_string(tag: int, value: bytes) -> str:
    encodings = {
        0x0C: "utf-8",       # UTF8String
        0x13: "ascii",       # PrintableString
        0x14: "latin-1",     # TeletexString
        0x16: "ascii",       # IA5String
        0x1E: "utf-16-be",   # BMPString
    }
    return value.decode(encodings.get(tag, "utf-8"), errors="replace")


def _decode_der_time(tag: int, value: bytes) -> datetime:
    text = value.decode("ascii")
    if not text.endswith("Z"):
        raise ValueError("certificate time is not UTC")
    if tag == 0x17:  # UTCTime
        if len(text) != 13:
            raise ValueError("invalid UTCTime")
        short_year = int(text[:2])
        year = 1900 + short_year if short_year >= 50 else 2000 + short_year
        return datetime(
            year,
            int(text[2:4]),
            int(text[4:6]),
            int(text[6:8]),
            int(text[8:10]),
            int(text[10:12]),
            tzinfo=timezone.utc,
        )
    if tag == 0x18:  # GeneralizedTime
        return datetime.strptime(text, "%Y%m%d%H%M%SZ").replace(
            tzinfo=timezone.utc
        )
    raise ValueError("unsupported certificate time encoding")


def extract_signature_algorithm(der: bytes) -> str:
    """Extract the signature algorithm from a DER-encoded certificate.

    Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, ... }
    The second element is an AlgorithmIdentifier whose first member is
    the algorithm OID. Returns 'unknown' on any parsing problem.
    """
    try:
        _tag, content, _ = _read_tlv(der, 0)          # outer SEQUENCE
        _t, _tbs, offset = _read_tlv(content, 0)      # skip tbsCertificate
        _t, alg_id, _ = _read_tlv(content, offset)    # signatureAlgorithm
        tag, oid_value, _ = _read_tlv(alg_id, 0)      # algorithm OID
        if tag != 0x06:
            raise ValueError("expected OBJECT IDENTIFIER")
        oid = decode_oid(oid_value)
        return _SIGNATURE_OIDS.get(oid, oid)
    except (ValueError, IndexError):
        return "unknown"
