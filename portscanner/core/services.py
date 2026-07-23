"""Well-known port to service name mapping.

Based on IANA service names and nmap's top ports frequency data.
"""

COMMON_PORTS: dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain",
    67: "dhcp",
    68: "dhcp",
    69: "tftp",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    119: "nntp",
    123: "ntp",
    135: "msrpc",
    137: "netbios-ns",
    138: "netbios-dgm",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    162: "snmptrap",
    179: "bgp",
    194: "irc",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    500: "isakmp",
    514: "syslog",
    515: "printer",
    520: "rip",
    587: "submission",
    631: "ipp",
    636: "ldaps",
    873: "rsync",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1194: "openvpn",
    1433: "ms-sql-s",
    1434: "ms-sql-m",
    1521: "oracle",
    1723: "pptp",
    2049: "nfs",
    2082: "cpanel",
    2083: "cpanel-ssl",
    2181: "zookeeper",
    2375: "docker",
    2376: "docker-ssl",
    3000: "http-dev",
    3306: "mysql",
    3389: "ms-wbt-server",
    3690: "svn",
    4000: "remoteanything",
    4040: "spark",
    4369: "epmd",
    4444: "krb524",
    4500: "ipsec-nat-t",
    5000: "upnp",
    5001: "commplex-link",
    5060: "sip",
    5432: "postgresql",
    5601: "kibana",
    5672: "amqp",
    5900: "vnc",
    5985: "wsman",
    5986: "wsmans",
    6379: "redis",
    6443: "kubernetes",
    6667: "irc",
    7001: "weblogic",
    8000: "http-alt",
    8008: "http-alt",
    8080: "http-proxy",
    8081: "http-alt",
    8086: "influxdb",
    8088: "http-alt",
    8443: "https-alt",
    8888: "http-alt",
    9000: "cslistener",
    9042: "cassandra",
    9092: "kafka",
    9200: "elasticsearch",
    9300: "elasticsearch",
    9418: "git",
    9999: "abyss",
    11211: "memcached",
    15672: "rabbitmq-mgmt",
    27017: "mongodb",
    27018: "mongodb",
    28017: "mongodb-http",
    32400: "plex",
    50000: "db2",
    50070: "hadoop",
}

COMMON_UDP_PORTS: dict[int, str] = {
    53: "domain",
    67: "dhcps",
    68: "dhcpc",
    69: "tftp",
    123: "ntp",
    137: "netbios-ns",
    138: "netbios-dgm",
    161: "snmp",
    162: "snmptrap",
    500: "isakmp",
    514: "syslog",
    520: "route",
    623: "ipmi-rmcp",
    631: "ipp",
    1194: "openvpn",
    1434: "ms-sql-m",
    1701: "l2tp",
    1812: "radius",
    1813: "radius-acct",
    1900: "ssdp",
    2049: "nfs",
    4500: "ipsec-nat-t",
    5060: "sip",
    5353: "mdns",
    11211: "memcached",
}

# Top 100 most frequently open ports (approximation of nmap's frequency data)
TOP_100_PORTS: list[int] = [
    80, 23, 443, 21, 22, 25, 3389, 110, 445, 139,
    143, 53, 135, 3306, 8080, 1723, 111, 995, 993, 5900,
    1025, 587, 8888, 199, 1720, 465, 548, 113, 81, 6001,
    10000, 514, 5060, 179, 1026, 2000, 8443, 8000, 32768, 554,
    26, 1433, 49152, 2001, 515, 8008, 49154, 1027, 5666, 646,
    5000, 5631, 631, 49153, 8081, 2049, 88, 79, 5800, 106,
    2121, 1110, 49155, 6000, 513, 990, 5357, 427, 49156, 543,
    544, 5101, 144, 7, 389, 8009, 3128, 444, 9999, 5009,
    7070, 5190, 3000, 5432, 1900, 3986, 13, 1029, 9, 5051,
]

TOP_UDP_PORTS: list[int] = [
    53, 161, 123, 137, 138, 67, 68, 69, 500, 514,
    520, 631, 1434, 1900, 4500, 49152, 162, 2049, 5060, 5353,
    111, 1701, 1812, 1813, 623, 1194, 11211, 33434, 49153, 49154,
    49155, 49156, 49157, 49158, 49159, 49160, 7, 9, 13, 17,
    19, 37, 42, 49, 88, 135, 177, 427, 445, 1645,
    998, 996, 997, 999, 3283, 1025, 136, 2222, 32768, 1026,
    1646, 593, 518, 2048, 626, 1027, 1719, 497, 4444, 1023,
    65024, 49193, 1029, 1028, 17185, 1718, 49186, 2000, 31337, 49192,
    49201, 515, 2223, 443, 49181, 120, 158, 49200, 3703, 32815,
    5000, 32771, 33281, 1030, 1022, 32769, 5632, 10000, 49194, 49191,
]


def get_service_name(port: int, protocol: str = "tcp") -> str:
    """Return the well-known service name for a port, or 'unknown'."""
    if protocol.lower() == "udp":
        return COMMON_UDP_PORTS.get(port, "unknown")
    return COMMON_PORTS.get(port, "unknown")


def top_ports(n: int, protocol: str = "tcp") -> list[int]:
    """Return the N most common ports for TCP or UDP."""
    if n <= 0:
        raise ValueError("Top ports count must be greater than zero")
    if protocol.lower() == "udp":
        ranked = TOP_UDP_PORTS
        known = COMMON_UDP_PORTS
    else:
        ranked = TOP_100_PORTS
        known = COMMON_PORTS
    if n <= len(ranked):
        return ranked[:n]
    extra = [p for p in sorted(known) if p not in ranked]
    return (ranked + extra)[:n]
