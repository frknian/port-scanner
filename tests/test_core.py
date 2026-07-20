"""Unit tests for validators and service mapping."""

import unittest

from portscanner.core.services import get_service_name, top_ports
from portscanner.utils.validators import parse_ports, resolve_target


class TestParsePorts(unittest.TestCase):
    def test_single_port(self):
        self.assertEqual(parse_ports("80"), [80])

    def test_list(self):
        self.assertEqual(parse_ports("22,80,443"), [22, 80, 443])

    def test_range(self):
        self.assertEqual(parse_ports("20-25"), [20, 21, 22, 23, 24, 25])

    def test_mixed_and_deduplicated(self):
        self.assertEqual(parse_ports("80,80,79-81"), [79, 80, 81])

    def test_rejects_out_of_range(self):
        with self.assertRaises(ValueError):
            parse_ports("0")
        with self.assertRaises(ValueError):
            parse_ports("65536")

    def test_rejects_inverted_range(self):
        with self.assertRaises(ValueError):
            parse_ports("100-50")

    def test_rejects_empty(self):
        with self.assertRaises(ValueError):
            parse_ports("")


class TestResolveTarget(unittest.TestCase):
    def test_ipv4_passthrough(self):
        self.assertEqual(resolve_target("127.0.0.1"), "127.0.0.1")

    def test_localhost_resolves(self):
        self.assertEqual(resolve_target("localhost"), "127.0.0.1")

    def test_invalid_host_raises(self):
        with self.assertRaises(ValueError):
            resolve_target("this-host-should-not-exist.invalid")


class TestServices(unittest.TestCase):
    def test_known_service(self):
        self.assertEqual(get_service_name(22), "ssh")
        self.assertEqual(get_service_name(443), "https")

    def test_unknown_service(self):
        self.assertEqual(get_service_name(59999), "unknown")

    def test_top_ports(self):
        self.assertEqual(len(top_ports(10)), 10)
        self.assertIn(80, top_ports(10))
        # Caps at the number of known unique ports
        self.assertGreaterEqual(len(top_ports(10000)), 100)


if __name__ == "__main__":
    unittest.main()
