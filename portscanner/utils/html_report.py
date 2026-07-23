"""Standalone HTML report generation.

Produces a single self-contained .html file: pure HTML/CSS with a small
inline <script> for table sorting and the dark-mode toggle — no external
CDN, fonts or frameworks, so the report works offline and can be shared
safely. All dynamic values are HTML-escaped.
"""

from __future__ import annotations

from datetime import datetime, timezone
from html import escape
from pathlib import Path
from string import Template

from .. import __version__
from ..core.http_headers import HeadersReport
from ..core.recommendations import get_recommendation
from ..core.risk import classify_risk
from ..core.ssl_analysis import CertificateInfo
from ..scanner.base import PortResult
from .reporter import ScanReport

_CSS = """
:root {
  --bg: #f4f6f9; --fg: #1b1f24; --card: #ffffff; --border: #d9dee5;
  --muted: #5d6672; --accent: #2563eb;
  --open: #16a34a; --closed: #dc2626; --filtered: #d97706;
}
:root[data-theme="dark"] {
  --bg: #0d1117; --fg: #e6edf3; --card: #161b22; --border: #30363d;
  --muted: #8b949e; --accent: #58a6ff;
  --open: #3fb950; --closed: #f85149; --filtered: #d29922;
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    --bg: #0d1117; --fg: #e6edf3; --card: #161b22; --border: #30363d;
    --muted: #8b949e; --accent: #58a6ff;
    --open: #3fb950; --closed: #f85149; --filtered: #d29922;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0; background: var(--bg); color: var(--fg);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto,
               Helvetica, Arial, sans-serif;
  line-height: 1.5;
}
.container { max-width: 1100px; margin: 0 auto; padding: 2rem 1rem; }
header.top { display: flex; justify-content: space-between;
             align-items: center; flex-wrap: wrap; gap: 1rem; }
h1 { font-size: 1.5rem; margin: 0; }
h2 { font-size: 1.15rem; margin: 2rem 0 .75rem; }
.meta { color: var(--muted); font-size: .9rem; margin-top: .25rem; }
button#theme-toggle {
  background: var(--card); color: var(--fg); border: 1px solid var(--border);
  border-radius: 6px; padding: .4rem .8rem; cursor: pointer; font-size: .85rem;
}
.cards { display: grid; gap: .75rem; margin-top: 1.25rem;
         grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); }
.card {
  background: var(--card); border: 1px solid var(--border);
  border-radius: 8px; padding: .9rem 1rem;
}
.card .num { font-size: 1.6rem; font-weight: 700; }
.card .lbl { color: var(--muted); font-size: .8rem;
             text-transform: uppercase; letter-spacing: .04em; }
.num.open { color: var(--open); } .num.closed { color: var(--closed); }
.num.filtered { color: var(--filtered); }
.table-wrap { overflow-x: auto; background: var(--card);
              border: 1px solid var(--border); border-radius: 8px; }
table { width: 100%; border-collapse: collapse; font-size: .9rem; }
th, td { text-align: left; padding: .55rem .75rem;
         border-bottom: 1px solid var(--border); vertical-align: top; }
tbody tr:last-child td { border-bottom: none; }
thead th { cursor: pointer; user-select: none; white-space: nowrap;
           color: var(--muted); font-size: .78rem; text-transform: uppercase;
           letter-spacing: .04em; }
thead th:hover { color: var(--accent); }
thead th.sort-asc::after { content: " ▲"; }
thead th.sort-desc::after { content: " ▼"; }
.badge { display: inline-block; padding: .1rem .5rem; border-radius: 999px;
         font-size: .75rem; font-weight: 600; }
.badge.open { color: var(--open); background: color-mix(in srgb, var(--open) 15%, transparent); }
.badge.closed { color: var(--closed); background: color-mix(in srgb, var(--closed) 15%, transparent); }
.badge.filtered { color: var(--filtered); background: color-mix(in srgb, var(--filtered) 15%, transparent); }
.risk { font-weight: 700; font-size: .78rem; }
.risk-low { color: var(--open); }
.risk-medium { color: var(--filtered); }
.risk-high { color: var(--closed); }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.muted { color: var(--muted); }
.panel { background: var(--card); border: 1px solid var(--border);
         border-radius: 8px; padding: 1rem 1.25rem; margin-top: .75rem; }
.panel dl { display: grid; grid-template-columns: 180px 1fr;
            gap: .3rem 1rem; margin: 0; font-size: .9rem; }
.panel dt { color: var(--muted); } .panel dd { margin: 0; }
footer { margin-top: 3rem; color: var(--muted); font-size: .8rem;
         border-top: 1px solid var(--border); padding-top: 1rem; }
@media print {
  body { background: #fff; color: #000; }
  #theme-toggle { display: none; }
  .card, .table-wrap, .panel { border-color: #bbb; background: #fff; }
  a { color: #000; }
}
"""

_JS = """
function sortTable(table, col, numeric) {
  var tbody = table.tBodies[0];
  var rows = Array.prototype.slice.call(tbody.rows);
  var asc = table.dataset.sortCol != String(col) || table.dataset.sortDir === "desc";
  rows.sort(function (a, b) {
    var x = a.cells[col].dataset.sortValue || a.cells[col].textContent.trim();
    var y = b.cells[col].dataset.sortValue || b.cells[col].textContent.trim();
    if (numeric) { x = parseFloat(x) || 0; y = parseFloat(y) || 0; }
    return (x < y ? -1 : (x > y ? 1 : 0)) * (asc ? 1 : -1);
  });
  rows.forEach(function (r) { tbody.appendChild(r); });
  table.dataset.sortCol = String(col);
  table.dataset.sortDir = asc ? "asc" : "desc";
  Array.prototype.forEach.call(table.tHead.rows[0].cells, function (th) {
    th.classList.remove("sort-asc", "sort-desc");
  });
  table.tHead.rows[0].cells[col].classList.add(asc ? "sort-asc" : "sort-desc");
}
document.querySelectorAll("table.sortable").forEach(function (table) {
  Array.prototype.forEach.call(table.tHead.rows[0].cells, function (th, i) {
    th.addEventListener("click", function () {
      sortTable(table, i, th.dataset.type === "number");
    });
  });
});
(function () {
  var root = document.documentElement;
  try {
    var saved = localStorage.getItem("portscanner-theme");
    if (saved) { root.dataset.theme = saved; }
  } catch (e) {}
  document.getElementById("theme-toggle").addEventListener("click", function () {
    var dark = root.dataset.theme === "dark" ||
      (root.dataset.theme !== "light" &&
       window.matchMedia("(prefers-color-scheme: dark)").matches);
    root.dataset.theme = dark ? "light" : "dark";
    try { localStorage.setItem("portscanner-theme", root.dataset.theme); } catch (e) {}
  });
})();
"""

_PAGE = Template("""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Port Scan Report — $title_target</title>
<style>$_CSS</style>
</head>
<body>
<div class="container">
  <header class="top">
    <div>
      <h1>Port Scan Report</h1>
      <div class="meta">
        Target(s): <strong>$targets</strong> &middot;
        Scan time: $scan_time &middot;
        Duration: $duration
      </div>
    </div>
    <button id="theme-toggle" type="button">Toggle dark mode</button>
  </header>

  <section class="cards">
    <div class="card"><div class="num open">$open</div><div class="lbl">Open</div></div>
    <div class="card"><div class="num closed">$closed</div><div class="lbl">Closed</div></div>
    <div class="card"><div class="num filtered">$filtered</div><div class="lbl">Filtered</div></div>
    <div class="card"><div class="num">$total</div><div class="lbl">Total scanned</div></div>
  </section>

$sections

  <footer>
    Generated by portscanner $version &middot; $generated &middot;
    For educational use on systems you own or are permitted to test only.
  </footer>
</div>
<script>$_JS</script>
</body>
</html>
""")


def export_html(reports: list[ScanReport], path: str | Path) -> None:
    """Write a standalone HTML report covering one or more targets."""
    total = sum(r.stats.total for r in reports)
    open_count = sum(r.stats.open for r in reports)
    closed = sum(r.stats.closed for r in reports)
    filtered = sum(r.stats.filtered for r in reports)
    duration = sum(r.duration for r in reports)
    scan_time = (
        min(r.started_at for r in reports).strftime("%Y-%m-%d %H:%M:%S UTC")
        if reports else "n/a"
    )
    targets = ", ".join(escape(r.target) for r in reports) or "n/a"

    html = _PAGE.substitute(
        _CSS=_CSS,
        _JS=_JS,
        title_target=targets,
        targets=targets,
        scan_time=scan_time,
        duration=f"{duration:.2f}s",
        open=open_count,
        closed=closed,
        filtered=filtered,
        total=total,
        sections="\n".join(_target_section(r) for r in reports),
        version=escape(__version__),
        generated=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    )
    Path(path).write_text(html, encoding="utf-8")


def _target_section(report: ScanReport) -> str:
    parts = [
        f'  <section>\n    <h2>Target: {escape(report.target)} '
        f'<span class="muted">({escape(report.address)})</span></h2>'
    ]
    parts.append(_ports_table(report.results))
    for cert in report.certificates:
        parts.append(_certificate_panel(report.target, cert))
    for hreport in report.header_reports:
        parts.append(_headers_table(hreport))
    parts.append("  </section>")
    return "\n".join(parts)


def _ports_table(results: list[PortResult]) -> str:
    if not results:
        return '    <p class="muted">No open ports found.</p>'
    rows = []
    for result in results:
        risk = classify_risk(result.port, result.service)
        recommendation = get_recommendation(result.service, result.port)
        rows.append(
            "      <tr>"
            f'<td data-sort-value="{result.port}" class="mono">'
            f"{result.port}</td>"
            f"<td>{escape(result.protocol)}</td>"
            f'<td><span class="badge {escape(result.state)}">'
            f"{escape(result.state)}</span></td>"
            f"<td>{escape(result.service)}</td>"
            f"<td>{escape(result.banner)}</td>"
            f'<td><span class="risk risk-{risk.level.value.lower()}" '
            f'title="{escape(risk.reason)}">{risk.level.value}</span></td>'
            f"<td>{escape(recommendation)}</td>"
            "</tr>"
        )
    return (
        '    <div class="table-wrap">\n'
        '    <table class="sortable">\n'
        "      <thead><tr>"
        '<th data-type="number">Port</th><th>Protocol</th><th>State</th>'
        "<th>Service</th><th>Banner</th><th>Risk</th><th>Recommendation</th>"
        "</tr></thead>\n"
        "      <tbody>\n" + "\n".join(rows) + "\n      </tbody>\n"
        "    </table>\n"
        "    </div>"
    )


def _certificate_panel(target: str, cert: CertificateInfo) -> str:
    status = (
        '<span class="risk risk-high">EXPIRED</span>'
        if cert.expired
        else f"{cert.days_remaining} days remaining"
    )
    return (
        '    <h2>SSL/TLS Certificate</h2>\n'
        '    <div class="panel"><dl>'
        f"<dt>Endpoint</dt><dd class=\"mono\">{escape(target)}:{cert.port}</dd>"
        f"<dt>Subject</dt><dd>{escape(cert.subject)}</dd>"
        f"<dt>Issuer</dt><dd>{escape(cert.issuer)}</dd>"
        f"<dt>TLS version</dt><dd>{escape(cert.tls_version)}</dd>"
        f"<dt>Signature algorithm</dt><dd>{escape(cert.signature_algorithm)}</dd>"
        f"<dt>Valid from</dt><dd>{cert.valid_from:%Y-%m-%d %H:%M:%S UTC}</dd>"
        f"<dt>Valid until</dt><dd>{cert.valid_until:%Y-%m-%d %H:%M:%S UTC}</dd>"
        f"<dt>Status</dt><dd>{status}</dd>"
        "</dl></div>"
    )


def _headers_table(hreport: HeadersReport) -> str:
    scheme = "https" if hreport.tls else "http"
    rows = []
    for finding in hreport.findings:
        if finding.present:
            state = '<span class="badge open">present</span>'
            detail = escape(finding.value)
        else:
            state = '<span class="badge closed">missing</span>'
            detail = escape(finding.recommendation)
        rows.append(
            f"      <tr><td>{escape(finding.name)}</td>"
            f"<td>{state}</td><td>{detail}</td></tr>"
        )
    return (
        f"    <h2>HTTP Security Headers — "
        f'<span class="mono">{scheme}://{escape(hreport.host)}:'
        f"{hreport.port}</span> (HTTP {hreport.status_code})</h2>\n"
        '    <div class="table-wrap">\n'
        '    <table class="sortable">\n'
        "      <thead><tr><th>Header</th><th>Status</th>"
        "<th>Value / Recommendation</th></tr></thead>\n"
        "      <tbody>\n" + "\n".join(rows) + "\n      </tbody>\n"
        "    </table>\n"
        "    </div>"
    )
