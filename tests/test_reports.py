"""Unit tests for the report exporters (XML, HTML, JSON, CSV, TXT)."""

import csv
import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from portscanner.scanner.base import PortResult, ScanStats
from portscanner.utils.html_report import export_html
from portscanner.utils.reporter import (
    ScanReport,
    export_csv,
    export_json,
    export_txt,
    export_xml,
)


def _sample_report() -> ScanReport:
    results = [
        PortResult(22, "tcp", "open", "ssh", "OpenSSH_8.9"),
        PortResult(80, "tcp", "open", "http", "nginx"),
        PortResult(23, "tcp", "open", "telnet", ""),
    ]
    return ScanReport(
        target="example.com",
        address="93.184.216.34",
        results=results,
        stats=ScanStats(total=100, open=3, closed=90, filtered=7),
        started_at=datetime(2026, 7, 22, 12, 0, 0, tzinfo=timezone.utc),
        duration=3.42,
    )


class TestXmlReport(unittest.TestCase):
    def test_well_formed_with_metadata_and_ports(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.xml"
            export_xml([_sample_report()], path)
            raw = path.read_text(encoding="utf-8")
            self.assertTrue(raw.startswith("<?xml"))
            root = ET.parse(path).getroot()

        self.assertEqual(root.tag, "portscan")
        metadata = root.find("metadata")
        self.assertIsNotNone(metadata)
        self.assertEqual(metadata.findtext("targets"), "example.com")
        self.assertEqual(metadata.findtext("duration_seconds"), "3.42")
        stats = metadata.find("stats")
        self.assertEqual(stats.get("open"), "3")
        self.assertEqual(stats.get("closed"), "90")
        self.assertEqual(stats.get("filtered"), "7")

        ports = root.find("target/ports")
        self.assertEqual(len(ports.findall("port")), 3)
        telnet = ports.find("port[@number='23']")
        self.assertEqual(telnet.findtext("state"), "open")
        self.assertEqual(telnet.findtext("service"), "telnet")
        self.assertEqual(telnet.find("risk").get("level"), "HIGH")
        self.assertTrue(telnet.findtext("recommendation"))

    def test_indentation_produces_multiline_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.xml"
            export_xml([_sample_report()], path)
            lines = path.read_text(encoding="utf-8").splitlines()
        self.assertGreater(len(lines), 10)


class TestHtmlReport(unittest.TestCase):
    def test_contains_all_required_sections(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.html"
            export_html([_sample_report()], path)
            html = path.read_text(encoding="utf-8")

        for needle in (
            "example.com", "Port Scan Report", "Open", "Closed", "Filtered",
            "Total scanned", "<table", "telnet", "nginx", "HIGH",
            "Scan time", "Duration", "sortable", "theme-toggle",
            "@media print", "prefers-color-scheme",
        ):
            self.assertIn(needle, html)

    def test_is_self_contained_no_external_cdn(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.html"
            export_html([_sample_report()], path)
            html = path.read_text(encoding="utf-8")
        self.assertNotIn('src="http', html)
        self.assertNotIn('href="http', html)
        self.assertNotIn("@import", html)

    def test_dynamic_content_is_escaped(self):
        report = _sample_report()
        report.results.append(
            PortResult(9999, "tcp", "open", "abyss", "<script>alert(1)</script>")
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.html"
            export_html([report], path)
            html = path.read_text(encoding="utf-8")
        self.assertNotIn("<script>alert(1)", html)
        self.assertIn("&lt;script&gt;", html)


class TestJsonExport(unittest.TestCase):
    def test_enriched_results_and_stats(self):
        report = _sample_report()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            export_json(report.results, path, "example.com", reports=[report])
            payload = json.loads(path.read_text(encoding="utf-8"))

        self.assertEqual(payload["target"], "example.com")
        self.assertEqual(payload["open_ports"], 3)
        first = payload["results"][0]
        self.assertEqual(first["risk"], "LOW")
        self.assertIn("recommendation", first)
        self.assertEqual(payload["stats"]["open"], 3)
        self.assertEqual(payload["duration_seconds"], 3.42)
        self.assertIn("analysis", payload)

    def test_multi_target_results_keep_target_identity(self):
        first = _sample_report()
        second = _sample_report()
        second.target = "other.example"
        second.address = "192.0.2.20"
        second.results = [PortResult(443, "tcp", "open", "https")]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            export_json(
                first.results + second.results,
                path,
                "example.com,other.example",
                reports=[first, second],
            )
            payload = json.loads(path.read_text(encoding="utf-8"))

        self.assertEqual(len(payload["targets"]), 2)
        self.assertEqual(len(payload["analysis"]), 2)
        https = next(row for row in payload["results"] if row["port"] == 443)
        self.assertEqual(https["target"], "other.example")
        self.assertEqual(https["address"], "192.0.2.20")

    def test_legacy_call_signature_still_works(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            export_json([PortResult(80, "tcp", "open", "http")], path, "host")
            payload = json.loads(path.read_text(encoding="utf-8"))
        self.assertNotIn("stats", payload)
        self.assertEqual(payload["results"][0]["port"], 80)


class TestCsvExport(unittest.TestCase):
    def test_risk_columns_added(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.csv"
            export_csv([PortResult(23, "tcp", "open", "telnet")], path)
            with open(path, encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
        self.assertEqual(rows[0]["port"], "23")
        self.assertEqual(rows[0]["risk"], "HIGH")
        self.assertIn("Telnet", rows[0]["recommendation"])

    def test_report_rows_include_target_and_address(self):
        report = _sample_report()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.csv"
            export_csv(report.results, path, reports=[report])
            with open(path, encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
        self.assertEqual(rows[0]["target"], "example.com")
        self.assertEqual(rows[0]["address"], "93.184.216.34")


class TestTxtExport(unittest.TestCase):
    def test_includes_security_assessment(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.txt"
            export_txt([PortResult(21, "tcp", "open", "ftp")], path, "host")
            text = path.read_text(encoding="utf-8")
        self.assertIn("Scan results for host", text)
        self.assertIn("21/tcp", text)
        self.assertIn("Security assessment", text)
        self.assertIn("MEDIUM", text)
        self.assertIn("SFTP", text)

    def test_reports_are_grouped_by_target(self):
        first = _sample_report()
        second = _sample_report()
        second.target = "other.example"
        second.address = "192.0.2.20"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.txt"
            export_txt(
                first.results + second.results,
                path,
                "example.com,other.example",
                reports=[first, second],
            )
            text = path.read_text(encoding="utf-8")
        self.assertIn("Scan results for example.com (93.184.216.34)", text)
        self.assertIn("Scan results for other.example (192.0.2.20)", text)


if __name__ == "__main__":
    unittest.main()
