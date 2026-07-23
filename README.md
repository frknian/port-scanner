# Port Scanner

A high-performance, multi-threaded network port scanner written in Python, designed as a lightweight educational alternative to Nmap. Built to demonstrate network programming, concurrency, and cybersecurity fundamentals.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![CI](https://github.com/frknian/port-scanner/actions/workflows/ci.yml/badge.svg)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-In%20Development-orange)

---

## Installation

### From PyPI

```bash
pip install portscanner
portscanner scanme.nmap.org
```

### From source

```bash
git clone https://github.com/frknian/port-scanner.git
cd port-scanner
python -m venv .venv && source .venv/bin/activate
pip install -e .
portscanner scanme.nmap.org
```

For SYN scans and privileged ICMP discovery, install the optional extra:

```bash
pip install -e ".[syn]"
```

---

## Features

- **Multiple Scan Types**
  - TCP Connect scan — full three-way handshake, reliable, no root needed
  - SYN (half-open) scan — faster and stealthier, requires root *(raw sockets via scapy)*
  - UDP scan — discover DNS, NTP, SNMP and other UDP services
- **Concurrency** — thread pool for hundreds of ports per second
- **Service & Banner Grabbing** — identify service names and versions
- **Host Discovery** — ping sweep over CIDR ranges (ICMP with root, or TCP ping)
- **IPv4 & IPv6** — full support for both address families
- **Interactive CLI Mode** — `portscanner --interactive` or `portscanner>` shell
- **Real-time Progress Bar** — percentage, scanned/total ports, elapsed time, ETA
- **Port Risk Classification** — every open port gets a risk level (LOW / MEDIUM / HIGH) with security reasoning
- **Security Recommendations** — actionable hardening advice for every detected service
- **SSL/TLS Certificate Analysis** — retrieve and inspect server certificates (subject, issuer, validity, signature algorithm)
- **HTTP Security Headers Analysis** — checks for HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
- **Reporting**
  - JSON — enriched with target identity, risk, recommendations and analysis metadata
  - CSV — with target, address, risk and recommendation columns
  - TXT — with security assessment section
  - **HTML** — standalone report with dark mode, sortable table, printable layout
  - **XML** — well-formatted, UTF-8, full metadata and analysis
- **PyPI Package** — `pip install portscanner`, zero mandatory dependencies

---

## Architecture

```
portscanner/
├── portscanner/
│   ├── __init__.py           # Version
│   ├── cli.py                # CLI entry point & orchestration
│   ├── interactive.py        # Interactive shell (cmd.Cmd)
│   ├── scanner/
│   │   ├── base.py           # Abstract scanner, PortResult, ScanStats
│   │   ├── tcp.py            # TCP connect scanner
│   │   ├── syn.py            # SYN (half-open) scanner
│   │   └── udp.py            # UDP scanner
│   ├── core/
│   │   ├── banner.py         # Banner grabbing logic
│   │   ├── discovery.py      # Host discovery (ICMP / TCP ping)
│   │   ├── services.py       # Port → service mapping
│   │   ├── risk.py           # Port risk classification
│   │   ├── recommendations.py# Security hardening recommendations
│   │   ├── ssl_analysis.py   # SSL/TLS certificate inspection
│   │   └── http_headers.py   # HTTP security headers analysis
│   └── utils/
│       ├── progress.py       # Thread-safe terminal progress bar
│       ├── reporter.py       # JSON / CSV / TXT / XML export
│       ├── html_report.py    # Standalone HTML report generator
│       └── validators.py     # IP, hostname & port range validation
├── tests/                    # Unit tests
├── pyproject.toml            # PyPI packaging
├── requirements.txt          # Runtime dependencies (scapy optional)
└── README.md
```

---

## Usage

```bash
# Basic TCP connect scan on common ports
portscanner scanme.nmap.org

# Scan a specific range with 200 threads
portscanner 192.168.1.1 -p 1-1000 -t 200

# SYN scan with service detection (requires sudo + scapy)
sudo portscanner 10.0.0.1 --syn -sV

# UDP scan on top 100 ports, export as JSON
sudo portscanner 10.0.0.1 --udp --top-ports 100 -oJ results.json

# Ping sweep — discover live hosts on a subnet (no port scan)
portscanner 192.168.1.0/24 -sn

# Scan an IPv6 host
portscanner ::1 -p 1-1024

# Multiple export formats at once
portscanner example.com -p 22,80,443 -sV -oJ report.json -oH report.html

# Interactive shell
portscanner --interactive
portscanner> scan example.com -p 1-1024 -sV
portscanner> show targets
portscanner> history
portscanner> profiles
```

---

### Options

| Flag | Description |
|------|-------------|
| `targets` | IPs, hostnames or CIDR ranges (e.g. `192.168.1.0/24`) |
| `-p, --ports` | Port range or list (e.g. `22,80,443` or `1-1024`) |
| `-t, --threads` | Concurrent threads (default: 100) |
| `--syn` | SYN (half-open) scan instead of TCP connect |
| `--udp` | UDP scan |
| `-sn, --ping-sweep` | Host discovery only — no port scanning |
| `-sV, --service-detection` | Banner grabbing & service version detection |
| `--top-ports N` | Scan the N most common ports |
| `-iL, --input-file FILE` | Read targets from a file |
| `-oJ, --output-json FILE` | Export as JSON |
| `-oC, --output-csv FILE` | Export as CSV |
| `-oN, --output-txt FILE` | Export as plain text |
| `-oX, --output-xml FILE` | Export as XML |
| `-oH, --output-html [FILE]` | Export as standalone HTML report (default: report.html) |
| `--no-progress` | Disable the real-time progress bar |
| `--skip-analysis` | Skip SSL certificate & HTTP header analysis |
| `--interactive` | Start the interactive shell |
| `--log-level` | Logging verbosity: DEBUG / INFO / WARNING / ERROR |
| `--timeout` | Per-port/host timeout in seconds (default: 1.0) |
| `-v, --version` | Show version and exit |

---

## New Features

### Interactive Progress Bar

![Progress Bar Screenshot](docs/progress-bar.png)

A real-time terminal progress bar showing percentage, scanned/total ports, elapsed time and estimated time of arrival (ETA). Thread-safe, updated during concurrent scanning.

### HTML Report

![HTML Report Screenshot](docs/html-report.png)

Generate a beautiful standalone HTML report at `report.html` with:
- Dark mode (auto-detects system preference + manual toggle, persisted to localStorage)
- Sortable columns (click any header)
- Print-friendly layout
- Open / Closed / Filtered port count cards
- Port table with risk level and recommendation columns
- SSL certificate panel (when detected)
- HTTP security headers table (when detected)
- No external CDN or dependencies — fully offline

### XML Report (`-oX`)

Well-formatted UTF-8 XML with full metadata, per-port results, risk classification, recommendations, and security analysis sections.

### Port Risk Classification

Every open port includes a risk level with a security explanation:

| Service | Risk | Reason |
|---------|------|--------|
| SSH | LOW | Standard encrypted remote access |
| HTTP | LOW | Plaintext but standard; enable TLS |
| FTP | MEDIUM | Credentials transmitted in cleartext |
| Telnet | HIGH | Completely unencrypted |
| SMB | HIGH | WannaCry/EternalBlue vector |
| MySQL | HIGH | Never expose databases to the internet |
| VNC | HIGH | Weak/no authentication typical |

Extend `core/risk.py` to add custom mappings.

### Security Recommendations

Actionable hardening advice for every detected service. Example:
- FTP → "Use SFTP or FTPS instead"
- Telnet → "Disable Telnet and use SSH instead"
- HTTP → "Redirect to HTTPS and enable HSTS"
- SMB → "Restrict with firewall, disable SMBv1"

Add new recommendations in `core/recommendations.py`.

### SSL/TLS Certificate Analysis

When an HTTPS or TLS-enabled port is detected, the scanner retrieves and displays:
- Subject & Issuer
- TLS version (e.g. `TLSv1.3`)
- Signature algorithm
- Valid-from / Valid-until dates
- Days remaining until expiration
- Expired status

No external dependencies — uses `ssl` stdlib and a minimal ASN.1/DER parser.

### HTTP Security Headers Analysis

For HTTP/HTTPS services, checks for standard security headers and reports which are present, which are missing, and how to fix the gaps:

| Header | Recommendation |
|--------|---------------|
| `Strict-Transport-Security` | Enable HSTS with a long `max-age` |
| `Content-Security-Policy` | Mitigate XSS with a CSP policy |
| `X-Frame-Options` | Set `DENY` or `SAMEORIGIN` |
| `X-Content-Type-Options` | Set `nosniff` |
| `Referrer-Policy` | Restrict referrer leakage |
| `Permissions-Policy` | Limit powerful feature access |

### Interactive CLI Mode

Start the interactive shell with `portscanner --interactive`:

```
portscanner> scan scanme.nmap.org -p 1-1024 -sV
portscanner> profiles quick
portscanner> show targets
portscanner> show reports
portscanner> history
portscanner> help
portscanner> exit
```

Supports persistent readline history, tab completion, and scan profiles (quick, web, full, stealth, udp).

---

## Sample Output

```
[*] Scanning scanme.nmap.org (45.33.32.156) | 1000 ports | 100 threads | TCPConnectScanner
[... progress bar ...]
[+] Done in 3.42s — 4 noteworthy port(s)

PORT       STATE          SERVICE        RISK       BANNER
22/tcp     open           ssh            LOW        OpenSSH_8.9p1 Ubuntu-3ubuntu0.6
53/tcp     open           domain         LOW        dnsmasq-2.90
80/tcp     open           http           LOW        nginx/1.24.0
443/tcp    open           https          LOW        nginx/1.24.0

Security recommendations
  ssh               Disable password auth and root login; keep OpenSSH updated.
  domain            Restrict recursive queries; keep DNS software patched.
  http              Redirect to HTTPS and enable HSTS.
  https             Keep TLS configuration and certificates up to date.
```

---

## Roadmap

- [x] TCP connect scanner with thread pool
- [x] SYN and UDP scans
- [x] Banner grabbing & service detection
- [x] Host discovery (ICMP / TCP ping sweep)
- [x] IPv4 & IPv6 support
- [x] JSON / CSV / TXT reporting
- [x] HTML & XML reporting
- [x] Interactive progress bar
- [x] Port risk classification
- [x] Security recommendations
- [x] SSL/TLS certificate analysis
- [x] HTTP security headers analysis
- [x] Interactive CLI mode
- [x] PyPI packaging (`portscanner` console script)
- [x] Unit tests (104+ tests)
- [x] CI pipeline (GitHub Actions: test matrix 3.10–3.13 + ruff lint)

---

## Development

```bash
# Run all unit tests (104+ tests)
python -m unittest discover -s tests -v

# Lint
pip install ruff && ruff check .

# Install locally for testing
pip install -e .
```

---

## Legal Disclaimer

> This tool is intended for **educational purposes** and for scanning **only systems you own or have explicit written permission to test**. Unauthorized port scanning may be illegal in your jurisdiction and can violate your ISP's terms of service. The author assumes no liability for misuse.

---

## License

Distributed under the MIT License. See `LICENSE` for more information.
