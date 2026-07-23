"""Unit tests for validators and service mapping."""

import unittest
from unittest.mock import patch

from portscanner.cli import _collect_targets, build_parser
from portscanner.core.services import get_service_name, top_ports
from portscanner.utils.validators import MAX_TARGETS, parse_ports, resolve_target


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


class TestCollectTargets(unittest.TestCase):
    def test_combined_target_count_is_limited(self):
        args = build_parser().parse_args(["first", "second"])
        with patch(
            "portscanner.cli.expand_targets",
            side_effect=[["first"] * MAX_TARGETS, ["second"]],
        ):
            with self.assertRaisesRegex(ValueError, "Target list"):
                _collect_targets(args)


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

    def test_udp_service_mapping_and_top_ports(self):
        self.assertEqual(get_service_name(123, "udp"), "ntp")
        self.assertEqual(get_service_name(80, "udp"), "unknown")
        self.assertEqual(top_ports(3, "udp"), [53, 161, 123])
        self.assertEqual(len(top_ports(100, "udp")), 100)

    def test_top_ports_rejects_non_positive_count(self):
        with self.assertRaises(ValueError):
            top_ports(0)


if __name__ == "__main__":
    unittest.main()
