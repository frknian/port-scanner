"""HTTP security headers analysis.

Checks a web service for the standard defensive response headers and
reports which are present, which are missing, and how to fix the gaps.
Uses only ``http.client`` from the standard library.
"""

from __future__ import annotations

import http.client
import logging
import socket
import ssl
from dataclasses import dataclass, field
from typing import Mapping

logger = logging.getLogger(__name__)

# (header, recommendation) — order controls report ordering.
SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    (
        "Strict-Transport-Security",
        "Enable HSTS with a long max-age so browsers always use HTTPS.",
    ),
    (
        "Content-Security-Policy",
        "Define a CSP to mitigate XSS and data-injection attacks.",
    ),
    (
        "X-Frame-Options",
        "Set 'DENY' or 'SAMEORIGIN' to prevent clickjacking.",
    ),
    (
        "X-Content-Type-Options",
        "Set 'nosniff' to stop MIME-type sniffing.",
    ),
    (
        "Referrer-Policy",
        "Set e.g. 'strict-origin-when-cross-origin' to limit referrer leakage.",
    ),
    (
        "Permissions-Policy",
        "Restrict access to powerful features (camera, microphone, ...).",
    ),
)

# Services treated as HTTP(S) for header analysis.
HTTP_SERVICES: frozenset[str] = frozenset({
    "http", "http-alt", "http-proxy", "http-dev", "https", "https-alt",
})

# Services/ports known to speak TLS.
TLS_SERVICES: frozenset[str] = frozenset({
    "https", "https-alt", "smtps", "ldaps", "imaps", "pop3s",
    "docker-ssl", "wsmans", "cpanel-ssl", "commplex-link",
})
TLS_PORTS: frozenset[int] = frozenset({443, 465, 636, 993, 995, 2083, 2376, 5986, 8443})


class HeaderAnalysisError(Exception):
    """Raised when the HTTP response cannot be retrieved."""


class _SNIHTTPSConnection(http.client.HTTPSConnection):
    """Connect to a resolved address while sending the original hostname as SNI."""

    def __init__(
        self,
        connect_host: str,
        port: int,
        timeout: float,
        context: ssl.SSLContext,
        server_hostname: str | None,
    ) -> None:
        super().__init__(
            server_hostname or connect_host,
            port,
            timeout=timeout,
            context=context,
        )
        self._connect_host = connect_host
        self._tls_server_hostname = server_hostname or connect_host

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self._connect_host, self.port),
            self.timeout,
            self.source_address,
        )
        if self._tunnel_host:
            self._tunnel()
        self.sock = self._context.wrap_socket(
            self.sock,
            server_hostname=self._tls_server_hostname,
        )


@dataclass
class HeaderFinding:
    """Analysis outcome for a single security header."""

    name: str
    present: bool
    value: str
    recommendation: str


@dataclass
class HeadersReport:
    """Full security-headers assessment for one web endpoint."""

    host: str
    port: int
    tls: bool
    status_code: int
    findings: list[HeaderFinding] = field(default_factory=list)

    @property
    def missing(self) -> list[HeaderFinding]:
        return [f for f in self.findings if not f.present]

    @property
    def present(self) -> list[HeaderFinding]:
        return [f for f in self.findings if f.present]


def is_http_service(service: str, port: int) -> bool:
    """True when the service/port combination is worth an HTTP probe."""
    return service in HTTP_SERVICES


def is_tls_service(service: str, port: int) -> bool:
    """True when the service/port combination is expected to speak TLS."""
    return service in TLS_SERVICES or port in TLS_PORTS


def evaluate_headers(headers: Mapping[str, str]) -> list[HeaderFinding]:
    """Compare received headers against the recommended set.

    Pure function — kept separate from the network code for testability.
    Header lookup is case-insensitive.
    """
    lowered = {name.lower(): value for name, value in headers.items()}
    findings: list[HeaderFinding] = []
    for name, recommendation in SECURITY_HEADERS:
        value = lowered.get(name.lower(), "")
        findings.append(
            HeaderFinding(
                name=name,
                present=bool(value),
                value=value,
                recommendation="" if value else recommendation,
            )
        )
    return findings


def analyze_security_headers(
    host: str,
    port: int,
    use_tls: bool,
    timeout: float = 5.0,
    host_header: str | None = None,
) -> HeadersReport:
    """Fetch a response from the endpoint and evaluate its headers.

    A HEAD request is tried first; servers that reject it (405/501) get
    a fallback GET. Raises :class:`HeaderAnalysisError` on failure.
    """
    connection = _make_connection(
        host, port, use_tls, timeout, server_hostname=host_header
    )
    request_headers = {"Host": host_header or host, "User-Agent": "portscanner"}
    try:
        status, headers = _request(connection, "HEAD", request_headers)
        if status in (405, 501):  # HEAD not allowed/implemented
            connection.close()
            connection = _make_connection(
                host, port, use_tls, timeout, server_hostname=host_header
            )
            status, headers = _request(connection, "GET", request_headers)
    except (OSError, http.client.HTTPException) as exc:
        connection.close()
        scheme = "https" if use_tls else "http"
        raise HeaderAnalysisError(
            f"Could not analyse headers on {scheme}://{host}:{port}: {exc}"
        ) from exc
    finally:
        connection.close()

    return HeadersReport(
        host=host,
        port=port,
        tls=use_tls,
        status_code=status,
        findings=evaluate_headers(headers),
    )


def _make_connection(
    host: str,
    port: int,
    use_tls: bool,
    timeout: float,
    server_hostname: str | None = None,
) -> http.client.HTTPConnection:
    if use_tls:
        # We only need response headers; certificate validity is assessed
        # separately by the SSL analysis module.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return _SNIHTTPSConnection(
            host, port, timeout, context, server_hostname
        )
    return http.client.HTTPConnection(host, port, timeout=timeout)


def _request(
    connection: http.client.HTTPConnection,
    method: str,
    headers: dict[str, str],
) -> tuple[int, dict[str, str]]:
    connection.request(method, "/", headers=headers)
    response = connection.getresponse()
    return response.status, dict(response.getheaders())
