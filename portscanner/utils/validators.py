"""Target resolution, CIDR expansion and port range parsing utilities."""

from __future__ import annotations

import ipaddress
import socket

MAX_PORT = 65535
MAX_TARGETS = 65536
MAX_THREADS = 1000


def resolve_host(target: str) -> tuple[str, socket.AddressFamily]:
    """Resolve a hostname or validate an IP literal.

    Returns (address, address_family). IPv4 is preferred when a hostname
    has both A and AAAA records. Raises ValueError on failure.
    """
    target = target.strip()
    try:
        ip = ipaddress.ip_address(target)
        family = socket.AF_INET if ip.version == 4 else socket.AF_INET6
        return str(ip), family
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(target, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ValueError(f"Cannot resolve host: {target}") from exc

    for family, _, _, _, sockaddr in infos:
        if family == socket.AF_INET:
            return sockaddr[0], socket.AF_INET
    family, _, _, _, sockaddr = infos[0]
    return sockaddr[0], family


def resolve_target(target: str) -> str:
    """Resolve a hostname or IP, returning the address only."""
    return resolve_host(target)[0]


def expand_targets(spec: str) -> list[str]:
    """Expand a CIDR like '192.168.1.0/24' into host addresses.

    Plain hosts/IPs are returned as a single-element list.
    """
    if "/" not in spec:
        return [spec]
    try:
        network = ipaddress.ip_network(spec.strip(), strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid CIDR notation: {spec}") from exc
    if network.version == 6:
        raise ValueError("IPv6 ranges are impractical to iterate; scan single hosts")
    host_count = (
        network.num_addresses
        if network.prefixlen >= 31
        else network.num_addresses - 2
    )
    if host_count > MAX_TARGETS:
        raise ValueError(
            f"CIDR range contains {host_count:,} hosts; "
            f"maximum is {MAX_TARGETS:,}"
        )
    hosts = [str(ip) for ip in network.hosts()]
    return hosts or [str(network.network_address)]


def parse_ports(spec: str) -> list[int]:
    """Parse a port specification like '22,80,443' or '1-1024' into a sorted list.

    Raises ValueError for malformed input or out-of-range ports.
    """
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, _, end_s = part.partition("-")
            start, end = int(start_s), int(end_s)
            if start > end:
                raise ValueError(f"Invalid range (start > end): {part}")
            _validate_port(start)
            _validate_port(end)
            ports.update(range(start, end + 1))
        else:
            port = int(part)
            _validate_port(port)
            ports.add(port)

    if not ports:
        raise ValueError(f"No valid ports in specification: {spec!r}")
    return sorted(ports)


def _validate_port(port: int) -> None:
    if not 1 <= port <= MAX_PORT:
        raise ValueError(f"Port out of range (1-{MAX_PORT}): {port}")
