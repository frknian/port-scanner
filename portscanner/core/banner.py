"""Banner grabbing and lightweight service fingerprinting.

Some services (SSH, FTP, SMTP...) announce themselves immediately after
the TCP handshake, while others (HTTP, databases...) stay silent until
the client speaks first. We keep per-port probes for the chatty ones
and fall back to a passive read for the rest.
"""

from __future__ import annotations

import socket

# Payloads to send before reading, keyed by port.
PROBES: dict[int, bytes] = {
    80: b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
    8080: b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
    8000: b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
    8888: b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
    443: b"",  # TLS needs a real handshake; handled separately if at all
    25: b"EHLO scanner\r\n",
    587: b"EHLO scanner\r\n",
    21: b"",   # FTP banners are sent proactively
    6379: b"PING\r\n",
}

MAX_BANNER_BYTES = 1024


def grab_banner(sock: socket.socket, port: int, timeout: float) -> str:
    """Read a service banner from an already-connected socket.

    Returns a single-line, human-readable banner string (may be empty).
    """
    try:
        probe = PROBES.get(port)
        if probe:
            sock.sendall(probe)
        sock.settimeout(min(timeout, 2.0))
        raw = sock.recv(MAX_BANNER_BYTES)
        return _sanitize(raw)
    except (OSError, socket.timeout):
        return ""


def _sanitize(raw: bytes) -> str:
    """Decode bytes and extract the most useful single-line banner.

    For HTTP responses the `Server` header is far more informative than
    the status line, so prefer it when present.
    """
    text = raw.decode("utf-8", errors="replace")
    lines = [line.strip() for line in text.splitlines() if line.strip()]

    for line in lines:
        if line.lower().startswith("server:"):
            return line.split(":", 1)[1].strip()[:120]
    return lines[0][:120] if lines else ""
