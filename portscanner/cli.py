"""Command-line interface and scan orchestration."""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from . import __version__
from .core.discovery import discover_hosts
from .core.services import top_ports
from .scanner.base import BaseScanner, PortResult
from .scanner.tcp import TCPConnectScanner
from .scanner.udp import UDPScanner
from .utils.reporter import export_csv, export_json, export_txt, format_line
from .utils.validators import expand_targets, parse_ports, resolve_host

# ANSI colors (no external dependency)
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"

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
    parser.add_argument("--timeout", type=float, default=1.0,
                        help="Per-port/host timeout in seconds (default: 1.0)")
    parser.add_argument("-v", "--version", action="version",
                        version=f"%(prog)s {__version__}")
    return parser


def _resolve_ports(args: argparse.Namespace) -> list[int]:
    if args.top_ports:
        return top_ports(args.top_ports)
    return parse_ports(args.ports or DEFAULT_PORTS)


def _collect_targets(args: argparse.Namespace) -> list[str]:
    specs = list(args.targets)
    if args.input_file:
        lines = Path(args.input_file).read_text(encoding="utf-8").splitlines()
        specs.extend(line.strip() for line in lines if line.strip())

    targets: list[str] = []
    for spec in specs:
        targets.extend(expand_targets(spec))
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


def _print_result(result: PortResult) -> None:
    print(f"{GREEN}{format_line(result)}{RESET}")


def ping_sweep(args: argparse.Namespace, targets: list[str]) -> int:
    resolved = [resolve_host(t) for t in targets]
    print(f"{CYAN}[*] Ping sweep | {len(resolved)} hosts | "
          f"{args.threads} threads{RESET}")

    started = time.perf_counter()
    results = discover_hosts(resolved, timeout=args.timeout, threads=args.threads)
    elapsed = time.perf_counter() - started

    up = [host for host in results if host.is_up]
    for host in up:
        print(f"{GREEN}Host is up ({host.method})  {host.address}{RESET}")
    print(f"{YELLOW}[+] {len(up)}/{len(results)} hosts up in {elapsed:.2f}s{RESET}")
    return 0


def scan_target(args: argparse.Namespace, target: str,
                ports: list[int]) -> list[PortResult]:
    ip, family = resolve_host(target)
    scanner = _make_scanner(args, ip, family)

    print(f"{CYAN}[*] Scanning {BOLD}{target}{RESET}{CYAN} ({ip}) | "
          f"{len(ports)} ports | {args.threads} threads | "
          f"{scanner.__class__.__name__}{RESET}")

    started = time.perf_counter()
    results = scanner.scan(ports, on_result=_print_result)
    elapsed = time.perf_counter() - started

    print(f"{YELLOW}[+] Done in {elapsed:.2f}s — "
          f"{len(results)} noteworthy port(s){RESET}\n")
    return results


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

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
        for target in targets:
            all_results.extend(scan_target(args, target, ports))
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
        print(f"{BOLD}PORT       STATE          SERVICE       BANNER{RESET}")
        for result in all_results:
            print(format_line(result))
        print()

    if args.output_json:
        export_json(all_results, args.output_json, ",".join(targets))
        print(f"{GREEN}[✓] JSON report → {args.output_json}{RESET}")
    if args.output_csv:
        export_csv(all_results, args.output_csv)
        print(f"{GREEN}[✓] CSV report → {args.output_csv}{RESET}")
    if args.output_txt:
        export_txt(all_results, args.output_txt, ",".join(targets))
        print(f"{GREEN}[✓] Text report → {args.output_txt}{RESET}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
