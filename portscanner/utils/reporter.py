"""Export scan results to JSON, CSV, plain text and XML.

The legacy exporters (JSON/CSV/TXT) keep their original signatures and
file layouts; new fields (risk, recommendation, stats) are purely
additive. ``ScanReport`` bundles everything a richer exporter (XML,
HTML) needs: results, statistics and the security analysis findings.
"""

from __future__ import annotations

import csv
import json
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .. import __version__
from ..core.http_headers import HeadersReport
from ..core.recommendations import get_recommendation
from ..core.risk import classify_risk
from ..core.ssl_analysis import CertificateInfo
from ..scanner.base import PortResult, ScanStats


@dataclass
class ScanReport:
    """Complete record of a scan against one target."""

    target: str
    address: str
    results: list[PortResult]
    stats: ScanStats
    started_at: datetime
    duration: float
    certificates: list[CertificateInfo] = field(default_factory=list)
    header_reports: list[HeadersReport] = field(default_factory=list)


def result_to_dict(
    result: PortResult,
    target: str | None = None,
    address: str | None = None,
) -> dict:
    """Result as a dict, enriched with risk and recommendation data."""
    risk = classify_risk(result.port, result.service)
    payload = {
        **asdict(result),
        "risk": risk.level.value,
        "risk_reason": risk.reason,
        "recommendation": get_recommendation(result.service, result.port),
    }
    if target is not None:
        payload["target"] = target
    if address is not None:
        payload["address"] = address
    return payload


def export_json(
    results: list[PortResult],
    path: str | Path,
    target: str,
    reports: list[ScanReport] | None = None,
) -> None:
    enriched_results = [result_to_dict(r) for r in results]
    if reports:
        enriched_results = [
            result_to_dict(result, report.target, report.address)
            for report in reports
            for result in report.results
        ]
    payload: dict = {
        "target": target,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "open_ports": len(enriched_results),
        "results": enriched_results,
    }
    if reports:
        payload["duration_seconds"] = round(sum(r.duration for r in reports), 2)
        payload["stats"] = asdict(_combined_stats(reports))
        payload["targets"] = [
            {
                "target": report.target,
                "address": report.address,
                "stats": asdict(report.stats),
                "duration_seconds": round(report.duration, 2),
                "results": [
                    result_to_dict(result, report.target, report.address)
                    for result in report.results
                ],
                "analysis": _analysis_dict(report),
            }
            for report in reports
        ]
        payload["analysis"] = [
            {
                "target": report.target,
                "address": report.address,
                **_analysis_dict(report),
            }
            for report in reports
        ]
    Path(path).write_text(json.dumps(payload, indent=2), encoding="utf-8")


def export_csv(
    results: list[PortResult],
    path: str | Path,
    reports: list[ScanReport] | None = None,
) -> None:
    result_fields = [
        "port", "protocol", "state", "service", "banner",
        "risk", "recommendation",
    ]
    fieldnames = (
        ["target", "address", *result_fields] if reports else result_fields
    )
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        rows = (
            (
                report.target,
                report.address,
                result,
            )
            for report in reports or []
            for result in report.results
        ) if reports else ((None, None, result) for result in results)
        for target_name, address, result in rows:
            risk = classify_risk(result.port, result.service)
            row = {
                **asdict(result),
                "risk": risk.level.value,
                "recommendation": get_recommendation(result.service, result.port),
            }
            if reports:
                row = {"target": target_name, "address": address, **row}
            writer.writerow(row)


def export_txt(
    results: list[PortResult],
    path: str | Path,
    target: str,
    reports: list[ScanReport] | None = None,
) -> None:
    if reports:
        lines: list[str] = []
        for index, report in enumerate(reports):
            if index:
                lines.extend(["", "=" * 72, ""])
            lines.extend([
                f"Scan results for {report.target} ({report.address})",
                "",
            ])
            lines.extend(_txt_result_lines(report.results))
    else:
        lines = [f"Scan results for {target}", ""]
        lines.extend(_txt_result_lines(results))
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def _txt_result_lines(results: list[PortResult]) -> list[str]:
    lines = [format_line(r) for r in results]
    if results:
        lines.extend(["", "Security assessment", "-------------------"])
        for result in results:
            risk = classify_risk(result.port, result.service)
            recommendation = get_recommendation(result.service, result.port)
            lines.append(
                f"{result.port}/{result.protocol} {result.service}: "
                f"risk {risk.level.value} — {risk.reason}"
            )
            lines.append(f"  recommendation: {recommendation}")
    return lines


def export_xml(reports: list[ScanReport], path: str | Path) -> None:
    """Write a well-formatted UTF-8 XML report for one or more targets."""
    root = ET.Element("portscan", {
        "generator": f"portscanner {__version__}",
        "generated": datetime.now(timezone.utc).isoformat(),
    })
    metadata = ET.SubElement(root, "metadata")
    _sub(metadata, "targets", ",".join(r.target for r in reports))
    if reports:
        first = min(r.started_at for r in reports)
        _sub(metadata, "scan_time", first.isoformat())
        _sub(metadata, "duration_seconds",
             f"{sum(r.duration for r in reports):.2f}")
    stats = _combined_stats(reports)
    ET.SubElement(metadata, "stats", {
        "total": str(stats.total),
        "open": str(stats.open),
        "closed": str(stats.closed),
        "filtered": str(stats.filtered),
    })

    for report in reports:
        target_el = ET.SubElement(root, "target", {
            "hostname": report.target,
            "address": report.address,
            "scan_time": report.started_at.isoformat(),
            "duration_seconds": f"{report.duration:.2f}",
        })
        ports_el = ET.SubElement(target_el, "ports",
                                 {"count": str(len(report.results))})
        for result in report.results:
            port_el = ET.SubElement(ports_el, "port", {
                "number": str(result.port),
                "protocol": result.protocol,
            })
            _sub(port_el, "state", result.state)
            _sub(port_el, "service", result.service)
            if result.banner:
                _sub(port_el, "banner", result.banner)
            risk = classify_risk(result.port, result.service)
            _sub(port_el, "risk", risk.reason, {"level": risk.level.value})
            _sub(port_el, "recommendation",
                 get_recommendation(result.service, result.port))

        if report.certificates:
            certs_el = ET.SubElement(target_el, "ssl-certificates")
            for cert in report.certificates:
                cert_el = ET.SubElement(certs_el, "certificate", {
                    "port": str(cert.port),
                    "tls_version": cert.tls_version,
                })
                _sub(cert_el, "subject", cert.subject)
                _sub(cert_el, "issuer", cert.issuer)
                _sub(cert_el, "signature_algorithm", cert.signature_algorithm)
                _sub(cert_el, "valid_from", cert.valid_from.isoformat())
                _sub(cert_el, "valid_until", cert.valid_until.isoformat())
                _sub(cert_el, "days_remaining", str(cert.days_remaining))
                _sub(cert_el, "expired", str(cert.expired).lower())

        if report.header_reports:
            headers_el = ET.SubElement(target_el, "security-headers")
            for hreport in report.header_reports:
                endpoint_el = ET.SubElement(headers_el, "endpoint", {
                    "port": str(hreport.port),
                    "tls": str(hreport.tls).lower(),
                    "status_code": str(hreport.status_code),
                })
                for finding in hreport.findings:
                    finding_el = ET.SubElement(endpoint_el, "header", {
                        "name": finding.name,
                        "present": str(finding.present).lower(),
                    })
                    if finding.value:
                        _sub(finding_el, "value", finding.value)
                    if finding.recommendation:
                        _sub(finding_el, "recommendation", finding.recommendation)

    tree = ET.ElementTree(root)
    ET.indent(tree, space="  ")
    tree.write(path, encoding="utf-8", xml_declaration=True)


def format_line(result: PortResult) -> str:
    """Single aligned table row, reused by the CLI and the txt export."""
    label = f"{result.port}/{result.protocol}"
    banner = f"  {result.banner}" if result.banner else ""
    return f"{label:<10}{result.state:<14}{result.service:<14}{banner}".rstrip()


# ----------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------

def _sub(parent: ET.Element, tag: str, text: str,
         attrib: dict | None = None) -> ET.Element:
    element = ET.SubElement(parent, tag, attrib or {})
    element.text = text
    return element


def _combined_stats(reports: list[ScanReport]) -> ScanStats:
    combined = ScanStats()
    for report in reports:
        combined.total += report.stats.total
        combined.open += report.stats.open
        combined.closed += report.stats.closed
        combined.filtered += report.stats.filtered
    return combined


def _analysis_dict(report: ScanReport) -> dict:
    return {
        "certificates": [
            {
                "port": cert.port,
                "subject": cert.subject,
                "issuer": cert.issuer,
                "tls_version": cert.tls_version,
                "signature_algorithm": cert.signature_algorithm,
                "valid_from": cert.valid_from.isoformat(),
                "valid_until": cert.valid_until.isoformat(),
                "days_remaining": cert.days_remaining,
                "expired": cert.expired,
            }
            for cert in report.certificates
        ],
        "http_security_headers": [
            {
                "port": hreport.port,
                "tls": hreport.tls,
                "status_code": hreport.status_code,
                "headers": [asdict(f) for f in hreport.findings],
            }
            for hreport in report.header_reports
        ],
    }
