"""Command-line interface and scan orchestration."""

from __future__ import annotations

import argparse
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .core.discovery import HostResult, discover_hosts
from .core.http_headers import (
    HeaderAnalysisError,
    HeadersReport,
    analyze_security_headers,
    is_http_service,
    is_tls_service,
)
from .core.recommendations import get_recommendation
from .core.risk import RiskLevel, classify_risk
from .core.services import top_ports
from .core.ssl_analysis import (
    CertificateError,
    CertificateInfo,
    analyze_certificate,
)
from .scanner.base import BaseScanner, PortResult
from .scanner.tcp import TCPConnectScanner
from .scanner.udp import UDPScanner
from .utils.html_report import export_html
from .utils.progress import ProgressBar
from .utils.reporter import (
    ScanReport,
    export_csv,
    export_json,
    export_txt,
    export_xml,
    format_line,
)
from .utils.validators import MAX_TARGETS, expand_targets, parse_ports, resolve_host

logger = logging.getLogger(__name__)

# ANSI colors (no external dependency)
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"

RISK_COLORS = {
    RiskLevel.LOW: GREEN,
    RiskLevel.MEDIUM: YELLOW,
    RiskLevel.HIGH: RED,
}

DEFAULT_PORTS = "1-1024"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="portscanner",
        description="Multi-threaded network port scanner. "
                    "Only scan systems you own or have permission to test.",
    )
    parser.add_argument("targets", nargs="*",
                        help="IPs, hostnames or CIDR ranges (e.g. 192.168.1.0/24)")
    parser.add_argument("-p", "--ports", default=None,
                        help=f"Ports: '22,80,443' or '1-1024' (default: {DEFAULT_PORTS})")
    parser.add_argument("-t", "--threads", type=int, default=100,
                        help="Concurrent threads (default: 100)")
    scan_type = parser.add_mutually_exclusive_group()
    scan_type.add_argument("--syn", action="store_true",
                           help="SYN (half-open) scan; needs root + scapy")
    scan_type.add_argument("--udp", action="store_true", help="UDP scan")
    parser.add_argument("-sn", "--ping-sweep", action="store_true",
                        help="Host discovery only; disables port scanning")
    parser.add_argument("-sV", "--service-detection", action="store_true",
                        help="Enable banner grabbing / service detection")
    parser.add_argument("--top-ports", type=int, metavar="N", default=None,
                        help="Scan the N most common ports")
    parser.add_argument("-iL", "--input-file", metavar="FILE",
                        help="Read targets from a file (one per line)")
    parser.add_argument("-oJ", "--output-json", metavar="FILE", help="Export as JSON")
    parser.add_argument("-oC", "--output-csv", metavar="FILE", help="Export as CSV")
    parser.add_argument("-oN", "--output-txt", metavar="FILE", help="Export as text")
    parser.add_argument("-oX", "--output-xml", metavar="FILE", help="Export as XML")
    parser.add_argument("-oH", "--output-html", metavar="FILE", nargs="?",
                        const="report.html",
                        help="Export as standalone HTML report (default: report.html)")
    parser.add_argument("--no-progress", action="store_true",
                        help="Disable the real-time progress bar")
    parser.add_argument("--skip-analysis", action="store_true",
                        help="Skip SSL certificate & HTTP header analysis")
    parser.add_argument("--interactive", action="store_true",
                        help="Start the interactive shell (portscanner>)")
    parser.add_argument("--log-level", default="WARNING",
                        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
                        help="Logging verbosity (default: WARNING)")
    parser.add_argument("--timeout", type=float, default=1.0,
                        help="Per-port/host timeout in seconds (default: 1.0)")
    parser.add_argument("-v", "--version", action="version",
                        version=f"%(prog)s {__version__}")
    return parser


def _resolve_ports(args: argparse.Namespace) -> list[int]:
    if args.top_ports is not None:
        protocol = "udp" if args.udp else "tcp"
        return top_ports(args.top_ports, protocol=protocol)
    return parse_ports(args.ports or DEFAULT_PORTS)


def _collect_targets(args: argparse.Namespace) -> list[str]:
    specs = list(args.targets)
    if args.input_file:
        lines = Path(args.input_file).read_text(encoding="utf-8").splitlines()
        specs.extend(line.strip() for line in lines if line.strip())

    targets: list[str] = []
    for spec in specs:
        targets.extend(expand_targets(spec))
        if len(targets) > MAX_TARGETS:
            raise ValueError(
                f"Target list contains more than {MAX_TARGETS:,} hosts"
            )
    return targets


def _make_scanner(args: argparse.Namespace, ip: str, family) -> BaseScanner:
    if args.syn:
        from .scanner.syn import SYNScanner  # imported lazily: needs scapy
        return SYNScanner(ip, timeout=args.timeout, threads=args.threads, family=family)
    if args.udp:
        return UDPScanner(ip, timeout=args.timeout, threads=args.threads, family=family)
    return TCPConnectScanner(
        ip,
        timeout=args.timeout,
        threads=args.threads,
        detect_service=args.service_detection,
        family=family,
    )


def _make_progress(total: int, label: str, args: argparse.Namespace,
                   unit: str = "ports") -> ProgressBar:
    enabled = not args.no_progress and sys.stderr.isatty()
    return ProgressBar(total, label=label, enabled=enabled, unit=unit)


def ping_sweep(args: argparse.Namespace, targets: list[str]) -> int:
    resolved = [resolve_host(t) for t in targets]
    print(f"{CYAN}[*] Ping sweep | {len(resolved)} hosts | "
          f"{args.threads} threads{RESET}")

    bar = _make_progress(len(resolved), "Discovering hosts", args, unit="hosts")

    def on_host(host: HostResult) -> None:
        if host.is_up:
            bar.write(f"{GREEN}Host is up ({host.method})  {host.address}{RESET}")

    started = time.perf_counter()
    results = discover_hosts(resolved, timeout=args.timeout, threads=args.threads,
                             on_result=on_host, on_progress=bar.advance)
    bar.finish()
    elapsed = time.perf_counter() - started

    up = [host for host in results if host.is_up]
    print(f"{YELLOW}[+] {len(up)}/{len(results)} hosts up in {elapsed:.2f}s{RESET}")
    return 0


def scan_target(args: argparse.Namespace, target: str,
                ports: list[int]) -> ScanReport:
    ip, family = resolve_host(target)
    scanner = _make_scanner(args, ip, family)

    print(f"{CYAN}[*] Scanning {BOLD}{target}{RESET}{CYAN} ({ip}) | "
          f"{len(ports)} ports | {args.threads} threads | "
          f"{scanner.__class__.__name__}{RESET}")

    bar = _make_progress(len(ports), f"Scanning {target}", args)

    def on_result(result: PortResult) -> None:
        bar.write(f"{GREEN}{format_line(result)}{RESET}")

    started_at = datetime.now(timezone.utc)
    started = time.perf_counter()
    results = scanner.scan(ports, on_result=on_result, on_progress=bar.advance)
    elapsed = time.perf_counter() - started
    bar.finish()

    print(f"{YELLOW}[+] Done in {elapsed:.2f}s — "
          f"{len(results)} noteworthy port(s){RESET}\n")

    certificates: list[CertificateInfo] = []
    header_reports: list[HeadersReport] = []
    if not args.skip_analysis:
        certificates, header_reports = _run_analysis(target, ip, results,
                                                     args.timeout)

    return ScanReport(
        target=target,
        address=ip,
        results=results,
        stats=scanner.stats,
        started_at=started_at,
        duration=elapsed,
        certificates=certificates,
        header_reports=header_reports,
    )


# ----------------------------------------------------------------------
# Security analysis (SSL certificates + HTTP security headers)
# ----------------------------------------------------------------------

def _run_analysis(
    target: str,
    ip: str,
    results: list[PortResult],
    timeout: float,
) -> tuple[list[CertificateInfo], list[HeadersReport]]:
    certificates: list[CertificateInfo] = []
    header_reports: list[HeadersReport] = []
    # Pass the hostname as SNI / Host header when the target is not an IP.
    hostname = target if target != ip else None
    for result in results:
        if result.protocol != "tcp" or result.state != "open":
            continue
        if is_tls_service(result.service, result.port):
            cert = _try_certificate(ip, result.port, timeout, hostname)
            if cert:
                certificates.append(cert)
        if is_http_service(result.service, result.port):
            report = _try_headers(ip, result, timeout, hostname)
            if report:
                header_reports.append(report)
    return certificates, header_reports


def _try_certificate(
    ip: str, port: int, timeout: float, server_hostname: str | None
) -> CertificateInfo | None:
    try:
        cert = analyze_certificate(
            ip, port, timeout=max(timeout, 3.0), server_hostname=server_hostname
        )
    except CertificateError as exc:
        logger.warning("SSL analysis failed for %s:%s: %s", ip, port, exc)
        print(f"{RED}[!] SSL analysis failed for port {port}: {exc}{RESET}")
        return None
    _print_certificate(cert)
    return cert


def _try_headers(
    ip: str, result: PortResult, timeout: float, hostname: str | None
) -> HeadersReport | None:
    use_tls = is_tls_service(result.service, result.port)
    try:
        report = analyze_security_headers(
            ip, result.port, use_tls,
            timeout=max(timeout, 3.0), host_header=hostname,
        )
    except HeaderAnalysisError as exc:
        logger.warning("Header analysis failed for %s:%s: %s",
                       ip, result.port, exc)
        print(f"{RED}[!] Header analysis failed for port "
              f"{result.port}: {exc}{RESET}")
        return None
    _print_headers(report)
    return report


def _print_certificate(cert: CertificateInfo) -> None:
    status = (
        f"{RED}EXPIRED{RESET}"
        if cert.expired
        else f"{cert.days_remaining} days remaining"
    )
    print(f"{CYAN}[+] SSL/TLS certificate ({cert.host}:{cert.port}){RESET}")
    print(f"    Subject:    {cert.subject}")
    print(f"    Issuer:     {cert.issuer}")
    print(f"    TLS:        {cert.tls_version} ({cert.signature_algorithm})")
    print(f"    Validity:   {cert.valid_from:%Y-%m-%d} → "
          f"{cert.valid_until:%Y-%m-%d} ({status})")


def _print_headers(report: HeadersReport) -> None:
    scheme = "https" if report.tls else "http"
    print(f"{CYAN}[+] HTTP security headers "
          f"({scheme}://{report.host}:{report.port}) — "
          f"HTTP {report.status_code}{RESET}")
    for finding in report.findings:
        if finding.present:
            print(f"    {GREEN}✓{RESET} {finding.name}: {finding.value}")
        else:
            print(f"    {RED}✗{RESET} {finding.name} — {finding.recommendation}")


# ----------------------------------------------------------------------
# Output: summary table, recommendations, exports
# ----------------------------------------------------------------------

def _print_summary_table(
    results: list[PortResult],
    target_label: str | None = None,
) -> None:
    if target_label:
        print(f"{BOLD}Target: {target_label}{RESET}")
    print(f"{BOLD}PORT       STATE          SERVICE        "
          f"RISK       BANNER{RESET}")
    for result in results:
        risk = classify_risk(result.port, result.service)
        color = RISK_COLORS.get(risk.level, "")
        label = f"{result.port}/{result.protocol}"
        banner = f"  {result.banner}" if result.banner else ""
        print(f"{label:<10}{result.state:<14}{result.service:<14}"
              f"{color}{risk.level.value:<10}{RESET}{banner}".rstrip())
    print()


def _print_recommendations(results: list[PortResult]) -> None:
    seen: set[str] = set()
    advice: list[tuple[str, str]] = []
    for result in results:
        key = result.service if result.service != "unknown" else str(result.port)
        if key in seen:
            continue
        seen.add(key)
        advice.append((result.service,
                       get_recommendation(result.service, result.port)))
    if not advice:
        return
    print(f"{BOLD}Security recommendations{RESET}")
    for service, recommendation in advice:
        print(f"  {service:<16} {recommendation}")
    print()


def _export_reports(args: argparse.Namespace, targets: list[str],
                    all_results: list[PortResult],
                    reports: list[ScanReport]) -> None:
    joined = ",".join(targets)
    if args.output_json:
        export_json(all_results, args.output_json, joined, reports=reports)
        print(f"{GREEN}[✓] JSON report → {args.output_json}{RESET}")
    if args.output_csv:
        export_csv(all_results, args.output_csv, reports=reports)
        print(f"{GREEN}[✓] CSV report → {args.output_csv}{RESET}")
    if args.output_txt:
        export_txt(all_results, args.output_txt, joined, reports=reports)
        print(f"{GREEN}[✓] Text report → {args.output_txt}{RESET}")
    if args.output_xml:
        export_xml(reports, args.output_xml)
        print(f"{GREEN}[✓] XML report → {args.output_xml}{RESET}")
    if args.output_html:
        export_html(reports, args.output_html)
        print(f"{GREEN}[✓] HTML report → {args.output_html}{RESET}")


# ----------------------------------------------------------------------
# Entry points
# ----------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(levelname)s %(name)s: %(message)s",
    )
    if args.interactive:
        from .interactive import start_interactive_shell
        start_interactive_shell()
        return 0
    return execute(args)


def execute(args: argparse.Namespace) -> int:
    """Run a scan from already-parsed arguments (shared with the shell)."""
    try:
        targets = _collect_targets(args)
        if not targets:
            raise ValueError("No targets given (positional args or -iL)")
    except (ValueError, OSError) as exc:
        print(f"{RED}[!] {exc}{RESET}", file=sys.stderr)
        return 2

    try:
        if args.ping_sweep:
            return ping_sweep(args, targets)

        ports = _resolve_ports(args)
        all_results: list[PortResult] = []
        reports: list[ScanReport] = []
        for target in targets:
            report = scan_target(args, target, ports)
            reports.append(report)
            all_results.extend(report.results)
    except ValueError as exc:
        print(f"{RED}[!] {exc}{RESET}", file=sys.stderr)
        return 2
    except RuntimeError as exc:  # e.g. scapy missing for SYN scan
        print(f"{RED}[!] {exc}{RESET}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print(f"\n{RED}[!] Interrupted by user{RESET}")
        return 130

    if all_results:
        multiple_targets = len(reports) > 1
        for report in reports:
            if report.results:
                label = (
                    f"{report.target} ({report.address})"
                    if multiple_targets
                    else None
                )
                _print_summary_table(report.results, label)
        _print_recommendations(all_results)

    try:
        _export_reports(args, targets, all_results, reports)
    except OSError as exc:
        print(f"{RED}[!] Could not write report: {exc}{RESET}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
