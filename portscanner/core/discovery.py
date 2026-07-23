"""Host discovery: determine which hosts are alive before port scanning.

Two methods are supported:
  - ICMP echo ("ping") via scapy — needs root, most accurate
  - TCP ping — connects to a handful of well-known ports; even a
    connection *refused* (RST) proves the host answered and is alive.
    Works without any privileges.
"""

from __future__ import annotations

import errno
import os
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Callable

from ..utils.validators import MAX_THREADS

COMMON_TCP_PORTS = (80, 443, 22, 21, 25, 445, 3389, 8080)


@dataclass
class HostResult:
    """Discovery outcome for a single host."""

    address: str
    is_up: bool
    method: str  # "icmp" or "tcp"


def _is_root() -> bool:
    geteuid = getattr(os, "geteuid", None)
    return geteuid is not None and geteuid() == 0


def icmp_ping(
    address: str, family: socket.AddressFamily, timeout: float = 1.0
) -> bool:
    """Send a single ICMP echo request. Requires root and scapy."""
    try:
        from scapy.all import ICMP, IP, IPv6, ICMPv6EchoRequest, sr1
    except ImportError as exc:
        raise RuntimeError("ICMP ping requires scapy: pip install scapy") from exc

    if family == socket.AF_INET6:
        packet = IPv6(dst=address) / ICMPv6EchoRequest()
    else:
        packet = IP(dst=address) / ICMP()
    return sr1(packet, timeout=timeout, verbose=0) is not None


def tcp_ping(
    address: str,
    family: socket.AddressFamily,
    timeout: float = 1.0,
    ports: tuple[int, ...] = COMMON_TCP_PORTS,
) -> bool:
    """A host is up if any common port accepts OR actively refuses (RST)."""
    for port in ports:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            result = sock.connect_ex((address, port))
            if result in (0, errno.ECONNREFUSED):
                return True
        except OSError:
            pass
        finally:
            sock.close()
    return False


def ping_host(
    address: str, family: socket.AddressFamily, timeout: float = 1.0
) -> HostResult:
    """Pick the best available discovery method and probe one host."""
    if _is_root():
        try:
            return HostResult(address, icmp_ping(address, family, timeout), "icmp")
        except RuntimeError:
            pass  # scapy missing -> fall back to TCP
    return HostResult(address, tcp_ping(address, family, timeout), "tcp")


def discover_hosts(
    targets: list[tuple[str, socket.AddressFamily]],
    timeout: float = 1.0,
    threads: int = 100,
    on_result: Callable[[HostResult], None] | None = None,
    on_progress: Callable[[], None] | None = None,
) -> list[HostResult]:
    """Ping many hosts concurrently; results keep the input order."""
    if timeout <= 0:
        raise ValueError("Timeout must be greater than zero")
    if not 1 <= threads <= MAX_THREADS:
        raise ValueError(f"Threads must be between 1 and {MAX_THREADS}")
    results: dict[int, HostResult] = {}
    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {
            pool.submit(ping_host, addr, fam, timeout): i
            for i, (addr, fam) in enumerate(targets)
        }
        for future in as_completed(futures):
            result = future.result()
            results[futures[future]] = result
            if on_result:
                on_result(result)
            if on_progress:
                on_progress()
    return [results[i] for i in range(len(targets))]
