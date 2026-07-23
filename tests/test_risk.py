"""Unit tests for risk classification and security recommendations."""

import unittest

from portscanner.core.recommendations import get_recommendation
from portscanner.core.risk import RiskLevel, classify_risk


class TestRiskClassification(unittest.TestCase):
    def test_low_risk_services(self):
        self.assertEqual(classify_risk(22, "ssh").level, RiskLevel.LOW)
        self.assertEqual(classify_risk(80, "http").level, RiskLevel.LOW)
        self.assertEqual(classify_risk(443, "https").level, RiskLevel.LOW)

    def test_medium_risk_services(self):
        self.assertEqual(classify_risk(21, "ftp").level, RiskLevel.MEDIUM)
        self.assertEqual(classify_risk(3389, "ms-wbt-server").level,
                         RiskLevel.MEDIUM)

    def test_high_risk_services(self):
        self.assertEqual(classify_risk(23, "telnet").level, RiskLevel.HIGH)
        self.assertEqual(classify_risk(445, "microsoft-ds").level,
                         RiskLevel.HIGH)
        self.assertEqual(classify_risk(6379, "redis").level, RiskLevel.HIGH)

    def test_service_fallback_for_nonstandard_port(self):
        # Telnet on a non-standard port must still be rated HIGH.
        self.assertEqual(classify_risk(2323, "telnet").level, RiskLevel.HIGH)

    def test_reason_always_present(self):
        for port, service in [(23, "telnet"), (80, "http"), (59999, "unknown")]:
            self.assertTrue(classify_risk(port, service).reason)

    def test_unknown_port_defaults_to_low(self):
        info = classify_risk(59999, "unknown")
        self.assertEqual(info.level, RiskLevel.LOW)


class TestRecommendations(unittest.TestCase):
    def test_ftp(self):
        self.assertIn("SFTP", get_recommendation("ftp", 21))

    def test_telnet(self):
        self.assertIn("Disable Telnet", get_recommendation("telnet", 23))

    def test_http(self):
        self.assertIn("HTTPS", get_recommendation("http", 80))

    def test_smb(self):
        self.assertIn("firewall",
                      get_recommendation("microsoft-ds", 445).lower())

    def test_port_fallback(self):
        self.assertIn("SFTP", get_recommendation("unknown", 21))

    def test_unknown_service_gets_default_advice(self):
        self.assertTrue(get_recommendation("unknown", 59999))


if __name__ == "__main__":
    unittest.main()
