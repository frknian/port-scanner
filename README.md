# Port Scanner

A high-performance, multi-threaded network port scanner written in Python. Built to demonstrate network programming, concurrency, and cybersecurity fundamentals.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![CI](https://github.com/frknian/port-scanner/actions/workflows/ci.yml/badge.svg)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-In%20Development-orange)

---

## Features

- **Multiple Scan Types**
  - TCP Connect scan — full three-way handshake, reliable and works without root privileges
  - SYN (half-open) scan — faster and stealthier, requires root/admin privileges *(raw sockets)*
  - UDP scan — discover services like DNS, DHCP, SNMP running over UDP
- **Concurrency** — thread pool based scanning for hundreds of ports per second
- **Service & Banner Grabbing** — identify service name and version running on open ports
- **Host Discovery** — ping sweep over CIDR ranges; ICMP (with root) or unprivileged TCP ping
- **IPv4 & IPv6** — first-class support for both address families
- **Rich CLI** — argparse powered interface with colored output and progress feedback
- **Reporting** — export scan results as JSON, CSV or plain text

## Architecture

```
port-scanner/
├── portscanner/
│   ├── __init__.py
│   ├── cli.py              # Argument parsing & entry point
│   ├── scanner/
│   │   ├── __init__.py
│   │   ├── base.py         # Abstract scanner interface
│   │   ├── tcp.py          # TCP connect scanner
│   │   ├── syn.py          # SYN (half-open) scanner
│   │   └── udp.py          # UDP scanner
│   ├── core/
│   │   ├── banner.py       # Banner grabbing logic
│   │   ├── discovery.py    # Host discovery (ICMP / TCP ping)
│   │   └── services.py     # Port → service mapping & version detection
│   └── utils/
│       ├── reporter.py     # JSON / CSV / TXT export
│       └── validators.py   # IP, hostname & port range validation
├── tests/
├── requirements.txt
└── README.md
```

## Installation

```bash
git clone https://github.com/frknian/port-scanner.git
cd port-scanner
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
# Basic TCP connect scan on common ports
python -m portscanner scanme.nmap.org

# Scan a specific port range with 200 threads
python -m portscanner 192.168.1.1 -p 1-1000 -t 200

# SYN scan with service detection (requires sudo)
sudo python -m portscanner 10.0.0.1 --syn -sV

# UDP scan on top 100 ports, export results as JSON
sudo python -m portscanner 10.0.0.1 --udp --top-ports 100 -oJ results.json

# Scan multiple targets from a file, CSV output
python -m portscanner -iL targets.txt -oC report.csv

# Ping sweep: discover live hosts on a subnet (no port scan)
python -m portscanner 192.168.1.0/24 -sn

# Scan an IPv6 host
python -m portscanner ::1 -p 1-1024
```

### Options

| Flag | Description |
|------|-------------|
| `-p, --ports` | Port range or list (e.g. `22,80,443` or `1-1024`) |
| `-t, --threads` | Number of concurrent threads (default: 100) |
| `--syn` | Perform SYN (half-open) scan instead of TCP connect |
| `--udp` | Perform UDP scan |
| `-sn` | Ping sweep only — host discovery, no port scanning |
| `-sV` | Enable service/version detection & banner grabbing |
| `--top-ports N` | Scan the N most common ports |
| `-iL <file>` | Read targets from a file |
| `-oJ <file>` | Export results as JSON |
| `-oC <file>` | Export results as CSV |
| `--timeout` | Socket timeout in seconds (default: 1.0) |

## Sample Output

```
[*] Scanning 192.168.1.1 | 1000 ports | 200 threads
[+] Scan completed in 3.42s — 4 open ports found

PORT     STATE  SERVICE   BANNER
22/tcp   open   ssh       OpenSSH_8.9p1 Ubuntu-3ubuntu0.6
53/tcp   open   domain    dnsmasq-2.90
80/tcp   open   http      nginx/1.24.0
443/tcp  open   https     nginx/1.24.0
```

## Roadmap

- [x] Project scaffolding & documentation
- [x] TCP connect scanner with thread pool
- [x] CLI interface with argparse
- [x] JSON / CSV reporting
- [x] Banner grabbing & service detection
- [x] SYN scanner (raw packets via scapy — requires root)
- [x] UDP scanner
- [x] Unit tests
- [x] CI pipeline (GitHub Actions: test matrix 3.10–3.13 + ruff lint)
- [x] Host discovery (ICMP / TCP ping sweep with CIDR support)
- [x] IPv6 support

## Technologies & Concepts

- `socket` — low-level TCP/UDP networking (IPv4 & IPv6)
- `concurrent.futures` — thread-pool concurrency model
- `argparse` — CLI design
- `ipaddress` — CIDR expansion & address validation
- Raw packet crafting with scapy (SYN scan, ICMP discovery)
- Common port/service fingerprinting techniques

## Legal Disclaimer

> This tool is intended for **educational purposes** and for scanning **only systems you own or have explicit written permission to test**. Unauthorized port scanning may be illegal in your jurisdiction and can violate your ISP's terms of service. The author assumes no liability for misuse.

## License

Distributed under the MIT License. See `LICENSE` for more information.
