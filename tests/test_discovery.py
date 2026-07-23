"""Unit tests for host discovery and CIDR expansion."""

import socket
import unittest

from portscanner.core.discovery import tcp_ping
from portscanner.utils.validators import MAX_TARGETS, expand_targets, resolve_host


class TestExpandTargets(unittest.TestCase):
    def test_plain_host_passthrough(self):
        self.assertEqual(expand_targets("example.com"), ["example.com"])

    def test_cidr_expansion(self):
        self.assertEqual(
            expand_targets("192.168.1.0/30"),
            ["192.168.1.1", "192.168.1.2"],
        )

    def test_single_host_cidr(self):
        self.assertEqual(expand_targets("10.0.0.1/32"), ["10.0.0.1"])

    def test_invalid_cidr_raises(self):
        with self.assertRaises(ValueError):
            expand_targets("999.0.0.0/24")

    def test_ipv6_cidr_rejected(self):
        with self.assertRaises(ValueError):
            expand_targets("2001:db8::/64")

    def test_oversized_ipv4_cidr_rejected_before_expansion(self):
        with self.assertRaisesRegex(ValueError, "maximum"):
            expand_targets("10.0.0.0/8")

    def test_maximum_sized_ipv4_cidr_is_allowed(self):
        targets = expand_targets("192.0.0.0/16")
        self.assertLessEqual(len(targets), MAX_TARGETS)


class TestResolveHost(unittest.TestCase):
    def test_ipv4_literal(self):
        addr, family = resolve_host("127.0.0.1")
        self.assertEqual((addr, family), ("127.0.0.1", socket.AF_INET))

    def test_ipv6_literal(self):
        addr, family = resolve_host("::1")
        self.assertEqual((addr, family), ("::1", socket.AF_INET6))

    def test_localhost_resolves(self):
        addr, family = resolve_host("localhost")
        self.assertIn(family, (socket.AF_INET, socket.AF_INET6))
        self.assertTrue(addr)


class TestTcpPing(unittest.TestCase):
    def test_host_up_on_open_port(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        try:
            self.assertTrue(
                tcp_ping("127.0.0.1", socket.AF_INET, timeout=1.0, ports=(port,))
            )
        finally:
            server.close()

    def test_host_up_on_refused_port(self):
        # A RST from a closed port still proves the host answered.
        self.assertTrue(
            tcp_ping("127.0.0.1", socket.AF_INET, timeout=1.0, ports=(1,))
        )

    def test_host_down_on_timeout(self):
        # 192.0.2.0/24 is TEST-NET-1 (RFC 5737): guaranteed unroutable.
        self.assertFalse(
            tcp_ping("192.0.2.1", socket.AF_INET, timeout=0.2, ports=(80,))
        )


if __name__ == "__main__":
    unittest.main()
