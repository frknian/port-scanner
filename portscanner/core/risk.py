"""Port risk classification.

Every open port is assigned a risk level together with the security
reasoning behind it. The mapping is deliberately data-driven: extend
``PORT_RISK`` (per port) or ``SERVICE_RISK`` (per service name) to
teach the classifier about new services.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class RiskLevel(str, Enum):
    """Ordered risk levels for an exposed service."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


@dataclass(frozen=True)
class RiskInfo:
    """Risk assessment for a single open port."""

    level: RiskLevel
    reason: str


# Per-port assessments for well-known services.
PORT_RISK: dict[int, RiskInfo] = {
    21: RiskInfo(
        RiskLevel.MEDIUM,
        "FTP transmits credentials and data in cleartext.",
    ),
    23: RiskInfo(
        RiskLevel.HIGH,
        "Telnet is unencrypted; credentials and sessions can be sniffed "
        "or hijacked.",
    ),
    25: RiskInfo(
        RiskLevel.LOW,
        "SMTP is expected on mail servers; verify open-relay protection.",
    ),
    53: RiskInfo(
        RiskLevel.LOW,
        "DNS is a standard service; guard against amplification abuse.",
    ),
    69: RiskInfo(
        RiskLevel.HIGH,
        "TFTP has no authentication; anyone can read or write files.",
    ),
    80: RiskInfo(
        RiskLevel.LOW,
        "Plain HTTP; traffic is unencrypted but the service is standard.",
    ),
    111: RiskInfo(
        RiskLevel.MEDIUM,
        "rpcbind can leak NFS/RPC service details useful to attackers.",
    ),
    135: RiskInfo(
        RiskLevel.MEDIUM,
        "MSRPC exposes Windows internals; restrict to trusted networks.",
    ),
    139: RiskInfo(
        RiskLevel.HIGH,
        "NetBIOS is a legacy protocol with a long history of exploits.",
    ),
    161: RiskInfo(
        RiskLevel.MEDIUM,
        "SNMP often uses default community strings ('public'/'private').",
    ),
    389: RiskInfo(
        RiskLevel.MEDIUM,
        "LDAP may expose directory data; prefer LDAPS and bind auth.",
    ),
    443: RiskInfo(
        RiskLevel.LOW,
        "HTTPS is encrypted; keep TLS configuration and certificates current.",
    ),
    445: RiskInfo(
        RiskLevel.HIGH,
        "SMB is a prime ransomware/lateral-movement vector (WannaCry, "
        "EternalBlue); never expose it to untrusted networks.",
    ),
    1433: RiskInfo(
        RiskLevel.HIGH,
        "MS SQL Server should never be reachable from untrusted networks.",
    ),
    1521: RiskInfo(
        RiskLevel.HIGH,
        "Oracle DB exposure risks direct attacks on sensitive data.",
    ),
    2049: RiskInfo(
        RiskLevel.HIGH,
        "NFS exports can be mounted by unauthorized clients if misconfigured.",
    ),
    2375: RiskInfo(
        RiskLevel.HIGH,
        "Unauthenticated Docker API allows full container/host takeover.",
    ),
    3306: RiskInfo(
        RiskLevel.HIGH,
        "MySQL should not be exposed; risk of brute-force and data theft.",
    ),
    3389: RiskInfo(
        RiskLevel.MEDIUM,
        "RDP is a common brute-force and exploit target (e.g. BlueKeep).",
    ),
    5432: RiskInfo(
        RiskLevel.HIGH,
        "PostgreSQL should not be exposed to untrusted networks.",
    ),
    5900: RiskInfo(
        RiskLevel.HIGH,
        "VNC often runs with weak or no authentication and no encryption.",
    ),
    6379: RiskInfo(
        RiskLevel.HIGH,
        "Redis has no authentication by default; exposure risks data loss "
        "and remote code execution.",
    ),
    9200: RiskInfo(
        RiskLevel.HIGH,
        "Elasticsearch without auth exposes stored data and query APIs.",
    ),
    11211: RiskInfo(
        RiskLevel.HIGH,
        "Memcached is unauthenticated and usable for DDoS amplification.",
    ),
    27017: RiskInfo(
        RiskLevel.HIGH,
        "MongoDB without authentication risks full database exposure.",
    ),
}

# Fallback assessments keyed by service name (for non-standard ports).
SERVICE_RISK: dict[str, RiskInfo] = {
    "telnet": PORT_RISK[23],
    "ftp": PORT_RISK[21],
    "ftp-data": PORT_RISK[21],
    "tftp": PORT_RISK[69],
    "microsoft-ds": PORT_RISK[445],
    "netbios-ssn": PORT_RISK[139],
    "ms-sql-s": PORT_RISK[1433],
    "mysql": PORT_RISK[3306],
    "postgresql": PORT_RISK[5432],
    "oracle": PORT_RISK[1521],
    "nfs": PORT_RISK[2049],
    "vnc": PORT_RISK[5900],
    "redis": PORT_RISK[6379],
    "memcached": PORT_RISK[11211],
    "mongodb": PORT_RISK[27017],
    "elasticsearch": PORT_RISK[9200],
    "docker": PORT_RISK[2375],
    "ms-wbt-server": PORT_RISK[3389],
    "snmp": PORT_RISK[161],
    "ldap": PORT_RISK[389],
    "rpcbind": PORT_RISK[111],
    "msrpc": PORT_RISK[135],
    "http": PORT_RISK[80],
    "http-alt": PORT_RISK[80],
    "http-proxy": PORT_RISK[80],
    "https": PORT_RISK[443],
    "https-alt": PORT_RISK[443],
    "domain": PORT_RISK[53],
    "smtp": PORT_RISK[25],
}

DEFAULT_RISK = RiskInfo(
    RiskLevel.LOW,
    "No known critical exposure; verify the service is required and patched.",
)


def classify_risk(port: int, service: str = "unknown") -> RiskInfo:
    """Return the risk assessment for an open port.

    Per-port entries take precedence over per-service fallbacks, so a
    Telnet service on a non-standard port is still rated HIGH.
    """
    if port in PORT_RISK:
        return PORT_RISK[port]
    if service in SERVICE_RISK:
        return SERVICE_RISK[service]
    return DEFAULT_RISK
