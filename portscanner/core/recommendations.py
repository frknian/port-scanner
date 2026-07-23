"""Security hardening recommendations for detected services.

Recommendations are looked up by service name first (so non-standard
ports are covered) and then by port. Extend ``SERVICE_RECOMMENDATIONS``
or ``PORT_RECOMMENDATIONS`` to add new guidance.
"""

from __future__ import annotations

# Hardening advice keyed by service name.
SERVICE_RECOMMENDATIONS: dict[str, str] = {
    "ftp": "Use SFTP or FTPS instead; FTP is cleartext.",
    "ftp-data": "Use SFTP or FTPS instead; FTP is cleartext.",
    "telnet": "Disable Telnet and use SSH instead.",
    "smtp": "Enforce STARTTLS and disable open relaying.",
    "http": "Redirect to HTTPS and enable HSTS.",
    "http-alt": "Redirect to HTTPS and enable HSTS.",
    "http-proxy": "Redirect to HTTPS and enable HSTS.",
    "http-dev": "Do not expose development servers; redirect to HTTPS.",
    "https": "Keep TLS configuration and certificates up to date.",
    "https-alt": "Keep TLS configuration and certificates up to date.",
    "microsoft-ds": "Restrict with a firewall, disable SMBv1, require signing.",
    "netbios-ssn": "Restrict with a firewall; disable NetBIOS if unused.",
    "ms-wbt-server": "Enable Network Level Authentication; restrict via VPN/firewall.",
    "ms-sql-s": "Bind to trusted interfaces only; enforce strong auth.",
    "mysql": "Bind to localhost or a private network; enforce strong auth.",
    "postgresql": "Bind to localhost or a private network; enforce strong auth.",
    "oracle": "Restrict to trusted networks; enforce strong auth.",
    "mongodb": "Enable authentication and bind to trusted interfaces.",
    "redis": "Enable authentication (requirepass/ACL) and bind to localhost.",
    "memcached": "Bind to localhost; never expose to the internet.",
    "elasticsearch": "Enable authentication/TLS; restrict network access.",
    "vnc": "Tunnel over SSH or VPN; enforce a strong password.",
    "snmp": "Use SNMPv3; change default community strings.",
    "ldap": "Use LDAPS or StartTLS; require authenticated binds.",
    "nfs": "Restrict exports to trusted hosts; use NFSv4 with Kerberos.",
    "rpcbind": "Restrict with a firewall; disable if NFS is unused.",
    "docker": "Never expose the Docker API unauthenticated; use TLS.",
    "tftp": "Restrict to trusted networks; replace with SFTP if possible.",
    "domain": "Restrict recursive queries; keep DNS software patched.",
    "ssh": "Disable password auth and root login; keep OpenSSH updated.",
}

# Fallback advice for ports whose service name is not mapped.
PORT_RECOMMENDATIONS: dict[int, str] = {
    21: SERVICE_RECOMMENDATIONS["ftp"],
    23: SERVICE_RECOMMENDATIONS["telnet"],
    445: SERVICE_RECOMMENDATIONS["microsoft-ds"],
    3389: SERVICE_RECOMMENDATIONS["ms-wbt-server"],
}

DEFAULT_RECOMMENDATION = (
    "Verify the service is required, keep it patched, and restrict "
    "network exposure."
)


def get_recommendation(service: str = "unknown", port: int = 0) -> str:
    """Return hardening advice for a detected service."""
    if service in SERVICE_RECOMMENDATIONS:
        return SERVICE_RECOMMENDATIONS[service]
    if port in PORT_RECOMMENDATIONS:
        return PORT_RECOMMENDATIONS[port]
    return DEFAULT_RECOMMENDATION
