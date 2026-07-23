"""SYN (half-open) scanner using raw packets via scapy.

Sends a SYN and inspects the reply:
  - SYN-ACK  -> port is open (we send RST, never completing the handshake)
  - RST-ACK  -> port is closed
  - nothing  -> filtered

Requires root/administrator privileges and the optional `scapy` package.
"""

from __future__ import annotations

import socket

from ..core.services import get_service_name
from .base import BaseScanner, PortResult

try:
    from scapy.all import IP, TCP, IPv6, send, sr1  # type: ignore

    SCAPY_AVAILABLE = True
except ImportError:  # pragma: no cover - depends on environment
    SCAPY_AVAILABLE = False


class SYNScanner(BaseScanner):
    protocol = "tcp"

    def __init__(
        self,
        target: str,
        timeout: float = 1.0,
        threads: int = 100,
        family: socket.AddressFamily = socket.AF_INET,
    ):
        if not SCAPY_AVAILABLE:
            raise RuntimeError(
                "SYN scan requires scapy. Install it with: pip install scapy"
            )
        super().__init__(target, timeout, threads, family)

    def scan_port(self, port: int) -> PortResult:
        network_layer = IPv6 if self.family == socket.AF_INET6 else IP
        packet = network_layer(dst=self.target) / TCP(dport=port, flags="S")
        reply = sr1(packet, timeout=self.timeout, verbose=0)

        if reply is None or not reply.haslayer(TCP):
            return PortResult(port, self.protocol, "filtered")

        flags = reply[TCP].flags
        if flags & 0x12 == 0x12:  # SYN + ACK
            # Politely tear down the half-open connection.
            rst = network_layer(dst=self.target) / TCP(
                sport=reply[TCP].dport,
                dport=reply[TCP].sport,
                flags="R",
                seq=reply[TCP].ack,
            )
            send(rst, verbose=0)
            return PortResult(port, self.protocol, "open", get_service_name(port))
        if flags & 0x04:  # RST
            return PortResult(port, self.protocol, "closed")
        return PortResult(port, self.protocol, "filtered")
