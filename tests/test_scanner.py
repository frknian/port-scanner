"""Integration tests for the TCP connect scanner (IPv4 + IPv6)."""

import socket
import unittest

from portscanner.scanner.tcp import TCPConnectScanner


def _unused_port(family: int, host: str) -> int:
    """Bind an ephemeral port and release it, so nothing listens there."""
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.bind((host, 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class TestTCPConnectScanner(unittest.TestCase):
    def test_rejects_invalid_runtime_options(self):
        with self.assertRaises(ValueError):
            TCPConnectScanner("127.0.0.1", timeout=0)
        with self.assertRaises(ValueError):
            TCPConnectScanner("127.0.0.1", threads=0)
        with self.assertRaises(ValueError):
            TCPConnectScanner("127.0.0.1", threads=1001)

    def test_open_port_detected(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        try:
            scanner = TCPConnectScanner("127.0.0.1", timeout=1.0)
            self.assertEqual(scanner.scan_port(port).state, "open")
        finally:
            server.close()

    def test_refused_is_closed(self):
        port = _unused_port(socket.AF_INET, "127.0.0.1")
        scanner = TCPConnectScanner("127.0.0.1", timeout=1.0)
        self.assertEqual(scanner.scan_port(port).state, "closed")

    def test_ipv6_refused_is_closed(self):
        try:
            port = _unused_port(socket.AF_INET6, "::1")
        except OSError:
            self.skipTest("IPv6 not available on this host")
        scanner = TCPConnectScanner("::1", timeout=1.0, family=socket.AF_INET6)
        self.assertEqual(scanner.scan_port(port).state, "closed")


if __name__ == "__main__":
    unittest.main()
