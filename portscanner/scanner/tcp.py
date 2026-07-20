"""TCP connect() scanner — completes the full three-way handshake.

Does not require elevated privileges and is reliable, but is easily
logged by the target since connections are fully established.
"""

from __future__ import annotations

import errno
import socket

from ..core.banner import grab_banner
from ..core.services import get_service_name
from .base import BaseScanner, PortResult


class TCPConnectScanner(BaseScanner):
    protocol = "tcp"

    def __init__(
        self,
        target: str,
        timeout: float = 1.0,
        threads: int = 100,
        detect_service: bool = False,
        family: socket.AddressFamily = socket.AF_INET,
    ):
        super().__init__(target, timeout, threads, family)
        self.detect_service = detect_service

    def scan_port(self, port: int) -> PortResult:
        sock = socket.socket(self.family, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            result = sock.connect_ex((self.target, port))
            if result == 0:
                banner = (
                    grab_banner(sock, port, self.timeout) if self.detect_service else ""
                )
                return PortResult(
                    port=port,
                    protocol=self.protocol,
                    state="open",
                    service=get_service_name(port),
                    banner=banner,
                )
            if result == errno.ECONNREFUSED:
                return PortResult(port, self.protocol, "closed")
            # Timeouts and unreachable networks usually mean a firewall.
            return PortResult(port, self.protocol, "filtered")
        except OSError:
            return PortResult(port, self.protocol, "filtered")
        finally:
            sock.close()
