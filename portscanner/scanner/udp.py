"""UDP scanner.

UDP is connectionless, so "open" is inferred: we send a datagram and
wait. A response means open; an ICMP port-unreachable (surfaced by the
OS as ConnectionRefusedError on a connected UDP socket) means closed;
silence means the port is either open or filtered by a firewall.
"""

from __future__ import annotations

import socket

from ..core.services import get_service_name
from .base import BaseScanner, PortResult

# Service-specific payloads that elicit a response, keyed by port.
UDP_PAYLOADS: dict[int, bytes] = {
    53: b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x01",  # DNS root query
    123: b"\x1b" + b"\x00" * 47,  # NTP client request
    161: b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x04\x00\x00\x00\x01"
         b"\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05+\x06\x01\x02\x01\x05\x00",  # SNMP v1
}


class UDPScanner(BaseScanner):
    protocol = "udp"

    def scan_port(self, port: int) -> PortResult:
        sock = socket.socket(self.family, socket.SOCK_DGRAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect((self.target, port))
            payload = UDP_PAYLOADS.get(port, b"\x00")
            sock.send(payload)
            try:
                data = sock.recv(1024)
                banner = data.decode("utf-8", errors="replace").strip()[:120]
                return PortResult(port, self.protocol, "open",
                                  get_service_name(port, "udp"), banner)
            except socket.timeout:
                return PortResult(port, self.protocol, "open|filtered",
                                  get_service_name(port, "udp"))
        except ConnectionRefusedError:
            return PortResult(port, self.protocol, "closed")
        except OSError:
            return PortResult(port, self.protocol, "filtered")
        finally:
            sock.close()

    @staticmethod
    def is_reportable(result: PortResult) -> bool:
        # For UDP, only report ports that actually answered.
        return result.state == "open"
